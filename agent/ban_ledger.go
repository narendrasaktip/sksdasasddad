package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Per-task host block ledger. Field evidence: a live task repeated 403/Cloudflare
// probes thousands of times across intents; the gate_constant fact is per route,
// so a host-level ban (app IP ban / CDN block) kept getting fresh intents.
//
// A tool result that carries a ban signature (403/429 plus a ban marker) counts
// once per host; at banEscalateAt hits inside banWindow the host is marked
// blocked for banTTL. Planner add_intent then refuses new intents naming that
// host with the classification and remaining time, and the worker triage block
// tells the worker to record the classification fact and route away.
const (
	banEscalateAt = 2
	banWindow     = 5 * time.Minute
	banTTL        = 10 * time.Minute
)

type banEntry struct {
	hits     int
	first    time.Time
	last     time.Time
	class    string
	blocked  time.Time // zero until blocked
	deadline time.Time
}

var (
	banLedgerMu sync.Mutex
	banLedger   = map[string]*banEntry{}
)

// banURLHostRe pulls hosts out of tool output or an intent summary.
var banURLHostRe = regexp.MustCompile(`(?i)\b(?:https?|wss?)://([a-z0-9][a-z0-9._-]{2,})`)

// banHostRe matches a bare hostname token in free text (used for summaries
// without a scheme). Requires a dot and a known TLD-ish suffix to avoid
// matching words like "status" or file names.
var banHostRe = regexp.MustCompile(`(?i)\b([a-z0-9][a-z0-9-]{1,62}(?:\.[a-z0-9-]{1,63})+\.[a-z]{2,})\b`)

// knownHostTLDs keeps the bare-host regex from treating code identifiers like
// nsys.path.insert or datetime.datetime.now as blocked hostnames when tool
// output contains Python/JS source.
var knownHostTLDs = map[string]bool{
	"com": true, "net": true, "org": true, "id": true, "io": true, "co": true,
	"dev": true, "app": true, "cloud": true, "site": true, "online": true, "xyz": true,
	"info": true, "biz": true, "me": true, "tv": true, "us": true, "uk": true,
	"sg": true, "my": true, "shop": true, "store": true, "top": true, "vip": true,
	"cc": true, "to": true, "ai": true, "tech": true, "pro": true, "link": true,
	"live": true, "icu": true, "pw": true, "ws": true, "work": true, "life": true,
	"world": true, "today": true, "asia": true, "in": true, "jp": true, "cn": true,
	"kr": true, "de": true, "nl": true, "fr": true, "it": true, "ru": true,
	"br": true, "au": true, "ca": true, "ch": true, "se": true, "no": true,
	"es": true, "pl": true, "tr": true, "vn": true, "ph": true, "th": true,
	"tw": true, "hk": true, "nz": true, "za": true, "ae": true, "sa": true,
	"finance": true, "download": true, "stream": true, "trade": true, "space": true,
	"website": true, "host": true, "press": true, "page": true, "blog": true,
	"wiki": true, "network": true, "systems": true, "software": true, "digital": true,
	"agency": true, "solutions": true, "services": true, "tools": true, "media": true,
	"news": true, "group": true, "center": true, "market": true, "exchange": true,
}

func isLikelyBareHost(h string) bool {
	i := strings.LastIndexByte(h, '.')
	if i < 0 || i == len(h)-1 {
		return false
	}
	return knownHostTLDs[strings.ToLower(h[i+1:])]
}

// banMarkers are response signatures that mark a block rather than a normal
// application answer. Generic CDN headers alone do not count: a marker AND a
// 403/429 status token must both appear.
var banMarkers = []string{
	"ip_banned",
	"akses ditolak",
	"you have been blocked",
	"just a moment",
	"attention required",
	"cf-ray",
	"cf-mitigated",
	"too many requests",
	"gateway_fds_ip_banned",
	"access denied",
	"rate limit",
}

var banStatusTokens = []string{" 403", " 429", "\"status\":403", "\"status\": 403", "\"status\":429", "\"status\": 429", "http/1.1 403", "http/2 403", "http/1.1 429", "http/2 429"}

// banSignature reports whether a tool result text looks like a blocked
// response and the class hint from the marker found.
func banSignature(text string) (string, bool) {
	lower := strings.ToLower(text)
	if len(lower) > 200_000 {
		lower = lower[:200_000]
	}
	statusHit := false
	for _, tok := range banStatusTokens {
		if strings.Contains(lower, tok) {
			statusHit = true
			break
		}
	}
	if !statusHit {
		return "", false
	}
	for _, m := range banMarkers {
		if strings.Contains(lower, m) {
			switch {
			case strings.Contains(lower, "cf-ray") || strings.Contains(lower, "cf-mitigated"):
				return "edge/cdn block", true
			case strings.Contains(lower, "just a moment") || strings.Contains(lower, "attention required"):
				return "cloudflare challenge", true
			default:
				return "app-level ban/throttle (" + m + ")", true
			}
		}
	}
	return "403/429 response", true
}

// hostsInText extracts normalized (lowercase, no port) hostnames from text.
func hostsInText(text string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(h string) {
		h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		if i := strings.IndexByte(h, ':'); i >= 0 {
			h = h[:i]
		}
		if h == "" || seen[h] || !strings.Contains(h, ".") {
			return
		}
		seen[h] = true
		out = append(out, h)
	}
	for _, m := range banURLHostRe.FindAllStringSubmatch(text, 8) {
		add(m[1])
	}
	for _, m := range banHostRe.FindAllStringSubmatch(text, 12) {
		if isLikelyBareHost(m[1]) {
			add(m[1])
		}
	}
	return out
}

func banKey(taskID int64, host string) string {
	return fmt.Sprintf("%d|%s", taskID, host)
}

// noteHostBlock records one blocked response for each host in hosts. Returns
// the hosts that are now in the blocked state.
func noteHostBlock(taskID int64, hosts []string, class string) []string {
	return noteHostBlockFor(taskID, hosts, class, "")
}

func noteHostBlockFor(taskID int64, hosts []string, class, taskDir string) []string {
	if taskID <= 0 || len(hosts) == 0 {
		return nil
	}
	loadBanLedger(taskID, taskDir)
	now := time.Now()
	var blocked []string
	banLedgerMu.Lock()
	defer banLedgerMu.Unlock()
	for _, h := range hosts {
		k := banKey(taskID, h)
		e := banLedger[k]
		if e == nil || now.Sub(e.last) > banWindow && (e.blocked.IsZero() || now.After(e.deadline)) {
			e = &banEntry{first: now}
			banLedger[k] = e
		}
		e.hits++
		e.last = now
		if class != "" {
			e.class = class
		}
		if e.hits >= banEscalateAt && e.blocked.IsZero() {
			e.blocked = now
			e.deadline = now.Add(banTTL)
			blocked = append(blocked, h)
			slog.Warn("[ban] host blocked", "task_id", taskID, "host", h, "class", e.class,
				"hits", e.hits, "window", banWindow.String(), "ttl", banTTL.String(),
				"blocked_until", e.deadline.UTC().Format(time.RFC3339))
		}
	}
	saveBanLedgerLocked(taskID, taskDir)
	return blocked
}

type banFileEntry struct {
	Hits     int       `json:"hits"`
	First    time.Time `json:"first"`
	Last     time.Time `json:"last"`
	Class    string    `json:"class"`
	Blocked  time.Time `json:"blocked"`
	Deadline time.Time `json:"deadline"`
}

func banLedgerPath(taskDir string) string {
	if strings.TrimSpace(taskDir) == "" {
		return ""
	}
	return filepath.Join(taskDir, "ban_ledger.json")
}

// loadBanLedger restores this task's host-block state from disk so a server /
// worker restart does not immediately re-probe a quarantined host.
func loadBanLedger(taskID int64, taskDir string) {
	path := banLedgerPath(taskDir)
	if path == "" || taskID <= 0 {
		return
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var data map[string]banFileEntry
	if json.Unmarshal(raw, &data) != nil {
		return
	}
	prefix := strconv.FormatInt(taskID, 10) + "|"
	banLedgerMu.Lock()
	defer banLedgerMu.Unlock()
	for k, f := range data {
		if !strings.HasPrefix(k, prefix) {
			continue
		}
		if cur := banLedger[k]; cur == nil || f.Deadline.After(cur.deadline) || cur.deadline.IsZero() {
			banLedger[k] = &banEntry{hits: f.Hits, first: f.First, last: f.Last, class: f.Class, blocked: f.Blocked, deadline: f.Deadline}
		}
	}
}

func saveBanLedgerLocked(taskID int64, taskDir string) {
	path := banLedgerPath(taskDir)
	if path == "" || taskID <= 0 {
		return
	}
	prefix := strconv.FormatInt(taskID, 10) + "|"
	out := map[string]banFileEntry{}
	for k, e := range banLedger {
		if strings.HasPrefix(k, prefix) && e != nil {
			out[k] = banFileEntry{Hits: e.hits, First: e.first, Last: e.last, Class: e.class, Blocked: e.blocked, Deadline: e.deadline}
		}
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return
	}
	_ = os.MkdirAll(taskDir, 0o775)
	_ = os.WriteFile(path, raw, 0o600)
}

// bannedHostState returns the classification and remaining block time when the
// host is currently blocked for this task.
func bannedHostState(taskID int64, host string) (class string, remaining time.Duration, ok bool) {
	if taskID <= 0 {
		return "", 0, false
	}
	now := time.Now()
	banLedgerMu.Lock()
	defer banLedgerMu.Unlock()
	e := banLedger[banKey(taskID, strings.ToLower(host))]
	if e == nil || e.blocked.IsZero() || now.After(e.deadline) {
		return "", 0, false
	}
	return e.class, time.Until(e.deadline), true
}

// resetBanLedger clears the ledger (tests).
func resetBanLedger() {
	banLedgerMu.Lock()
	banLedger = map[string]*banEntry{}
	banLedgerMu.Unlock()
}

// observeToolResultForBan notes blocked responses seen in a tool result so the
// planner can refuse new intents on a host that has banned this task's egress.
func observeToolResultForBan(ctx context.Context, input, output string) {
	class, ok := banSignature(output)
	if !ok {
		return
	}
	ri := RunInfoFrom(ctx)
	if ri.TaskID <= 0 {
		return
	}
	hosts := hostsInText(output)
	hosts = append(hosts, hostsInText(input)...)
	if len(hosts) == 0 {
		return
	}
	taskDir := ""
	if info, ok := SandboxRunInfoFromContext(ctx); ok {
		taskDir = info.TaskDir
	}
	noteHostBlockFor(ri.TaskID, hosts, class, taskDir)
}

// checkBannedHostIntent refuses a new intent that names a host currently
// blocked for this task. Returns nil when no host in the summary is blocked.
func (t *ToolSet) checkBannedHostIntent(it intentItem) error {
	if t == nil || t.taskID <= 0 {
		return nil
	}
	if strings.TrimSpace(t.workBase) != "" {
		loadBanLedger(t.taskID, filepath.Join(t.workBase, "tasks", strconv.FormatInt(t.taskID, 10)))
	}
	for _, h := range hostsInText(it.Summary) {
		class, rem, ok := bannedHostState(t.taskID, h)
		if !ok {
			continue
		}
		if class == "" {
			class = "403/429"
		}
		return fmt.Errorf("host %s is blocked for this task (%s, %s left): repeated blocked responses were recorded; do not queue more probes there — record the classification as a fact and route to another host/surface (or wait for the operator to change egress). New requests to a blocked host only extend the ban",
			h, class, rem.Round(time.Second))
	}
	return nil
}
