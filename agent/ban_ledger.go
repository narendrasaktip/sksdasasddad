package agent

import (
	"context"
	"fmt"
	"log/slog"
	"regexp"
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
		add(m[1])
	}
	return out
}

func banKey(taskID int64, host string) string {
	return fmt.Sprintf("%d|%s", taskID, host)
}

// noteHostBlock records one blocked response for each host in hosts. Returns
// the hosts that are now in the blocked state.
func noteHostBlock(taskID int64, hosts []string, class string) []string {
	if taskID <= 0 || len(hosts) == 0 {
		return nil
	}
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
	return blocked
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
	noteHostBlock(ri.TaskID, hosts, class)
}

// checkBannedHostIntent refuses a new intent that names a host currently
// blocked for this task. Returns nil when no host in the summary is blocked.
func (t *ToolSet) checkBannedHostIntent(it intentItem) error {
	if t == nil || t.taskID <= 0 {
		return nil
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
