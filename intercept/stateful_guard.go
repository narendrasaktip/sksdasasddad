package intercept

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// StatefulGuardEnv controls whether the per-(task, host) stateful target
	// guard is active ("on" by default; "off"/"false"/"0"/"no" disables it).
	StatefulGuardEnv = "ARTEX_STATEFUL_GUARD"
	// StatefulLeaseTTLEnv sets the heartbeat inactivity TTL in integer seconds
	// before a held mutation lease becomes stale and reclaimable (default 900).
	StatefulLeaseTTLEnv = "ARTEX_STATEFUL_LEASE_TTL_S"
	// DefaultStatefulLeaseTTL is 900s (15m): provides a 300s safety margin over
	// Norma's 600s maximum Bash tool timeout so a single legitimate long tool
	// call cannot lose its lease mid-call while a pathological hang (ignoring
	// context past 900s) still frees the host.
	//
	// Residual risk: if a subprocess ignores cancellation and remains in-flight
	// past the 900s TTL, another intent may take over the lease; any subsequent
	// mutation call from the old holder is rejected once the new holder owns it.
	DefaultStatefulLeaseTTL    = 900 * time.Second
	maxStatefulLeaseTTLSeconds = 86400 // 24h cap to prevent time.Duration overflow

	DefaultLeaseWait = 120 * time.Second
	MaxLeaseWait     = 300 * time.Second
)

// StatefulGuardEnabled reports whether the stateful target guard is enabled
// (default on; disabled only by ARTEX_STATEFUL_GUARD=off|false|0|no,
// case-insensitive).
func StatefulGuardEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(StatefulGuardEnv))) {
	case "0", "false", "off", "no":
		return false
	default:
		return true
	}
}

// StatefulLeaseTTL returns the mutation-lease heartbeat TTL configured via
// ARTEX_STATEFUL_LEASE_TTL_S (integer seconds), defaulting to 900s.
// Zero, negative, non-numeric, or oversized values (>86400s) fall back safely
// to DefaultStatefulLeaseTTL without disabling the guard or overflowing.
func StatefulLeaseTTL() time.Duration {
	raw := strings.TrimSpace(os.Getenv(StatefulLeaseTTLEnv))
	if raw == "" {
		return DefaultStatefulLeaseTTL
	}
	secs, err := strconv.Atoi(raw)
	if err != nil || secs <= 0 || secs > maxStatefulLeaseTTLSeconds {
		return DefaultStatefulLeaseTTL
	}
	return time.Duration(secs) * time.Second
}

// LeaseStatus describes an active (or stale) per-host mutation lease.
type LeaseStatus struct {
	Host                    string    `json:"host"`
	HolderIntentID          int64     `json:"holder_intent_id"`
	AcquiredAt              time.Time `json:"acquired_at"`
	AgeSeconds              int64     `json:"age_seconds"`
	LastHeartbeat           time.Time `json:"last_heartbeat"`
	LastHeartbeatAgeSeconds int64     `json:"last_heartbeat_age_seconds"`
	TTLSeconds              int64     `json:"ttl_seconds"`
	Stale                   bool      `json:"stale"`
}

// WaitLeaseResult is returned by WaitForMutationLease / the wait_for_lease tool.
type WaitLeaseResult struct {
	Acquired                bool   `json:"acquired"`
	Host                    string `json:"host"`
	HolderIntentID          int64  `json:"holder_intent_id"`
	WaitedSeconds           int64  `json:"waited_s"`
	AgeSeconds              int64  `json:"age_s"` // true hold age, not the wait
	LastHeartbeatAgeSeconds int64  `json:"last_heartbeat_age_s"`
	TTLSeconds              int64  `json:"ttl_s"`
	Stale                   bool   `json:"stale"`
}

type mutationLease struct {
	intentID   int64
	acquiredAt time.Time
	lastBeat   time.Time
}

// StatefulTargetGuard enforces two per-(task, host) safety invariants on
// stateful targets, completely independent of the MITM traffic store:
//  1. Pre-mutation baseline gate: any mutating HTTP call is refused until at
//     least one read-only GET/HEAD call to that task+host has completed.
//  2. Mutation lease: only one intent per task may hold the mutation lease for
//     a given host at a time (scoped to the intent run, kept alive by tool
//     heartbeats up to ARTEX_STATEFUL_LEASE_TTL_S); read-only calls remain parallel.
type StatefulTargetGuard struct {
	mu        sync.Mutex
	leases    map[string]mutationLease // taskID+"\x00"+host -> lease entry
	baselines map[string]bool          // taskID+"\x00"+host -> true once read-only GET completed
	now       func() time.Time
	ttl       time.Duration
}

func NewStatefulTargetGuard() *StatefulTargetGuard {
	return &StatefulTargetGuard{
		leases:    map[string]mutationLease{},
		baselines: map[string]bool{},
		now:       time.Now,
	}
}

// SetClock overrides the clock used for lease timestamps and staleness checks (tests).
func (g *StatefulTargetGuard) SetClock(fn func() time.Time) {
	if g == nil || fn == nil {
		return
	}
	g.mu.Lock()
	g.now = fn
	g.mu.Unlock()
}

// SetTTL overrides the lease heartbeat TTL on this guard instance (0 = read env).
func (g *StatefulTargetGuard) SetTTL(d time.Duration) {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.ttl = d
	g.mu.Unlock()
}

func (g *StatefulTargetGuard) clockNow() time.Time {
	if g.now != nil {
		return g.now().UTC()
	}
	return time.Now().UTC()
}

func (g *StatefulTargetGuard) effectiveTTL() time.Duration {
	if g != nil && g.ttl > 0 {
		return g.ttl
	}
	return StatefulLeaseTTL()
}

// EffectiveTTL returns the heartbeat TTL currently applied by this guard.
func (g *StatefulTargetGuard) EffectiveTTL() time.Duration {
	if g == nil {
		return StatefulLeaseTTL()
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.effectiveTTL()
}

type statefulGuardKey struct{}
type statefulActorKey struct{}

// StatefulActor identifies the task and intent executing a tool call.
type StatefulActor struct {
	TaskID   string
	IntentID int64
}

func WithStatefulGuard(ctx context.Context, g *StatefulTargetGuard) context.Context {
	if g == nil {
		return ctx
	}
	return context.WithValue(ctx, statefulGuardKey{}, g)
}

func StatefulGuardFromContext(ctx context.Context) *StatefulTargetGuard {
	g, _ := ctx.Value(statefulGuardKey{}).(*StatefulTargetGuard)
	return g
}

func WithStatefulActor(ctx context.Context, taskID string, intentID int64) context.Context {
	return context.WithValue(ctx, statefulActorKey{}, StatefulActor{TaskID: taskID, IntentID: intentID})
}

func StatefulActorFromContext(ctx context.Context) (StatefulActor, bool) {
	a, ok := ctx.Value(statefulActorKey{}).(StatefulActor)
	return a, ok && a.TaskID != ""
}

func canonicalHost(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	return strings.TrimSuffix(h, ".")
}

func canonicalGuardKey(taskID, host string) string {
	return taskID + "\x00" + canonicalHost(host)
}

func nonNegDuration(d time.Duration) time.Duration {
	if d < 0 {
		return 0
	}
	return d
}

func buildLeaseStatus(host string, entry mutationLease, now time.Time, ttl time.Duration) LeaseStatus {
	heldAge := nonNegDuration(now.Sub(entry.acquiredAt))
	beatAge := nonNegDuration(now.Sub(entry.lastBeat))
	return LeaseStatus{
		Host:                    canonicalHost(host),
		HolderIntentID:          entry.intentID,
		AcquiredAt:              entry.acquiredAt.UTC(),
		AgeSeconds:              int64(heldAge / time.Second),
		LastHeartbeat:           entry.lastBeat.UTC(),
		LastHeartbeatAgeSeconds: int64(beatAge / time.Second),
		TTLSeconds:              int64(ttl / time.Second),
		Stale:                   beatAge >= ttl,
	}
}

// RecordBaseline records that a read-only baseline request succeeded for host
// in taskID.
func (g *StatefulTargetGuard) RecordBaseline(taskID, host string) {
	if g == nil || taskID == "" || strings.TrimSpace(host) == "" {
		return
	}
	g.mu.Lock()
	g.baselines[canonicalGuardKey(taskID, host)] = true
	g.mu.Unlock()
}

// HasBaseline reports whether a read-only baseline has been recorded for host
// in taskID.
func (g *StatefulTargetGuard) HasBaseline(taskID, host string) bool {
	if g == nil || taskID == "" || strings.TrimSpace(host) == "" {
		return false
	}
	g.mu.Lock()
	ok := g.baselines[canonicalGuardKey(taskID, host)]
	g.mu.Unlock()
	return ok
}

// AcquireMutationLease acquires the per-(taskID, host) mutation lease for
// intentID (re-entrant for the same intentID). Returns false and the holding
// intentID if another non-stale intent currently holds the lease.
func (g *StatefulTargetGuard) AcquireMutationLease(taskID, host string, intentID int64) (bool, int64) {
	ok, status := g.AcquireMutationLeaseStatus(taskID, host, intentID)
	return ok, status.HolderIntentID
}

// AcquireMutationLeaseStatus behaves like AcquireMutationLease and also returns
// the full LeaseStatus for diagnostics and conflict reporting.
func (g *StatefulTargetGuard) AcquireMutationLeaseStatus(taskID, host string, intentID int64) (bool, LeaseStatus) {
	if g == nil || taskID == "" || strings.TrimSpace(host) == "" || intentID <= 0 {
		return true, LeaseStatus{}
	}
	chost := canonicalHost(host)
	key := taskID + "\x00" + chost
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.clockNow()
	ttl := g.effectiveTTL()

	if entry, ok := g.leases[key]; ok && entry.intentID != 0 {
		if entry.intentID == intentID {
			entry.lastBeat = now
			g.leases[key] = entry
			return true, buildLeaseStatus(chost, entry, now, ttl)
		}
		beatAge := nonNegDuration(now.Sub(entry.lastBeat))
		if beatAge < ttl {
			return false, buildLeaseStatus(chost, entry, now, ttl)
		}
		heldAge := nonNegDuration(now.Sub(entry.acquiredAt))
		slog.Warn("[stateful-guard] taking over stale mutation lease",
			"task_id", taskID,
			"host", chost,
			"old_holder_intent_id", entry.intentID,
			"new_holder_intent_id", intentID,
			"held_age_s", int64(heldAge/time.Second),
			"last_heartbeat_age_s", int64(beatAge/time.Second),
			"ttl_s", int64(ttl/time.Second),
		)
	}

	entry := mutationLease{
		intentID:   intentID,
		acquiredAt: now,
		lastBeat:   now,
	}
	g.leases[key] = entry
	return true, buildLeaseStatus(chost, entry, now, ttl)
}

// WaitForMutationLease polls the internal guard (never the network) until the
// lease for (taskID, host) is free/stale/acquired by intentID or maxWait expires.
func (g *StatefulTargetGuard) WaitForMutationLease(ctx context.Context, taskID, host string, intentID int64, maxWait, pollInterval time.Duration) WaitLeaseResult {
	chost := canonicalHost(host)
	if maxWait <= 0 {
		maxWait = DefaultLeaseWait
	}
	if maxWait > MaxLeaseWait {
		maxWait = MaxLeaseWait
	}
	if pollInterval <= 0 {
		pollInterval = 250 * time.Millisecond
	}
	if !StatefulGuardEnabled() || g == nil || taskID == "" || chost == "" {
		ttlS := int64(StatefulLeaseTTL() / time.Second)
		if g != nil {
			ttlS = int64(g.EffectiveTTL() / time.Second)
		}
		return WaitLeaseResult{
			Acquired:       true,
			Host:           chost,
			HolderIntentID: intentID,
			TTLSeconds:     ttlS,
		}
	}

	startWall := time.Now()
	startClock := g.clockNowSnapshot()
	elapsedSeconds := func() int64 {
		wallS := int64(time.Since(startWall) / time.Second)
		clkS := int64(nonNegDuration(g.clockNowSnapshot().Sub(startClock)) / time.Second)
		if clkS > wallS {
			return clkS
		}
		return wallS
	}

	tryOnce := func() (WaitLeaseResult, bool) {
		if intentID > 0 {
			ok, st := g.AcquireMutationLeaseStatus(taskID, chost, intentID)
			return WaitLeaseResult{
				Acquired:                ok,
				Host:                    chost,
				HolderIntentID:          st.HolderIntentID,
				WaitedSeconds:           elapsedSeconds(),
				AgeSeconds:              st.AgeSeconds,
				LastHeartbeatAgeSeconds: st.LastHeartbeatAgeSeconds,
				TTLSeconds:              st.TTLSeconds,
				Stale:                   st.Stale,
			}, ok
		}
		sts := g.LeaseStatuses(taskID, chost)
		ttlS := int64(g.EffectiveTTL() / time.Second)
		if len(sts) == 0 {
			return WaitLeaseResult{
				Acquired:      true,
				Host:          chost,
				WaitedSeconds: elapsedSeconds(),
				TTLSeconds:    ttlS,
			}, true
		}
		st := sts[0]
		return WaitLeaseResult{
			Acquired:                st.Stale,
			Host:                    chost,
			HolderIntentID:          st.HolderIntentID,
			WaitedSeconds:           elapsedSeconds(),
			AgeSeconds:              st.AgeSeconds,
			LastHeartbeatAgeSeconds: st.LastHeartbeatAgeSeconds,
			TTLSeconds:              st.TTLSeconds,
			Stale:                   st.Stale,
		}, st.Stale
	}

	for {
		res, done := tryOnce()
		if done {
			return res
		}
		rem := maxWait - time.Since(startWall)
		if rem <= 0 {
			return res
		}
		step := pollInterval
		if rem < step {
			step = rem
		}
		timer := time.NewTimer(step)
		select {
		case <-ctx.Done():
			timer.Stop()
			res, _ = tryOnce()
			return res
		case <-timer.C:
		}
	}
}

func (g *StatefulTargetGuard) clockNowSnapshot() time.Time {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.clockNow()
}

// Heartbeat refreshes lastBeat on all active mutation leases currently held by
// (taskID, intentID). Does nothing for hosts held by a different intent.
func (g *StatefulTargetGuard) Heartbeat(taskID string, intentID int64) {
	if g == nil || taskID == "" || intentID <= 0 {
		return
	}
	prefix := taskID + "\x00"
	g.mu.Lock()
	now := g.clockNow()
	for k, entry := range g.leases {
		if strings.HasPrefix(k, prefix) && entry.intentID == intentID {
			entry.lastBeat = now
			g.leases[k] = entry
		}
	}
	g.mu.Unlock()
}

// TouchStatefulHeartbeat refreshes the lease heartbeat for the actor on ctx if
// both guard and actor are present and the stateful guard is enabled.
func TouchStatefulHeartbeat(ctx context.Context) {
	if !StatefulGuardEnabled() {
		return
	}
	g := StatefulGuardFromContext(ctx)
	actor, ok := StatefulActorFromContext(ctx)
	if g == nil || !ok {
		return
	}
	g.Heartbeat(actor.TaskID, actor.IntentID)
}

// LeaseStatuses returns sorted lease status entries for taskID (optionally
// filtered to a single canonical host when hostFilter is non-empty).
func (g *StatefulTargetGuard) LeaseStatuses(taskID, hostFilter string) []LeaseStatus {
	if g == nil || taskID == "" {
		return []LeaseStatus{}
	}
	prefix := taskID + "\x00"
	filter := canonicalHost(hostFilter)
	g.mu.Lock()
	now := g.clockNow()
	ttl := g.effectiveTTL()
	out := make([]LeaseStatus, 0, len(g.leases))
	for k, entry := range g.leases {
		if !strings.HasPrefix(k, prefix) || entry.intentID <= 0 {
			continue
		}
		host := strings.TrimPrefix(k, prefix)
		if filter != "" && host != filter {
			continue
		}
		out = append(out, buildLeaseStatus(host, entry, now, ttl))
	}
	g.mu.Unlock()
	slices.SortFunc(out, func(a, b LeaseStatus) int {
		return strings.Compare(a.Host, b.Host)
	})
	return out
}

// ReleaseIntent releases all mutation leases held by (taskID, intentID).
func (g *StatefulTargetGuard) ReleaseIntent(taskID string, intentID int64) {
	if g == nil || taskID == "" || intentID <= 0 {
		return
	}
	prefix := taskID + "\x00"
	g.mu.Lock()
	for k, entry := range g.leases {
		if strings.HasPrefix(k, prefix) && entry.intentID == intentID {
			delete(g.leases, k)
		}
	}
	g.mu.Unlock()
}

var (
	// Flags are case-sensitive: curl -x is the proxy, -f fails on HTTP errors
	// and -D dumps headers; none of them sends a body. --method is wget's.
	mutatingMethodFlagRe = regexp.MustCompile(`(?:^|\s)(?:-X|--request|--method)\s*=*\s*\\?["']?(?i:POST|PUT|PATCH|DELETE)\b`)
	// A short flag takes its value attached or separate (-d@body.json, -d'{}').
	// --json, curl -T/--upload-file and wget's --post-data/--post-file send a
	// body too.
	mutatingBodyFlagRe = regexp.MustCompile(`(?:^|\s)(?:-d|-F|--data[\w-]*|--json|--form[\w-]*|--upload-file|--post-data|--post-file)(?:[\s=@'"{\\]|$)`)
	// curl also takes the value fully attached, with no separator at all
	// (-dfoo=1, -Tshell.php, -Ffile=@payload). Among curl's short flags only d, F
	// and T send a body, and each is the only flag with that letter, so the
	// letter right after the dash is unambiguous; a value that merely contains a
	// d, F or T (-Dheaders.txt) is not. Only curl parses these as values: wget's
	// -T is a timeout, so this stays scoped to a curl invocation.
	curlAttachedBodyRe   = regexp.MustCompile(`\bcurl\b[^;&|]*\s-[dFT]`)
	mutatingScriptCallRe = regexp.MustCompile(`(?i)(?:\.(?:post|put|patch|delete)\s*\(|http\.Post|method\s*[=:]\s*["'](?:POST|PUT|PATCH|DELETE)["']|urlopen\s*\([^)]*data\s*=)`)
	scriptURLRe          = regexp.MustCompile(`(?i)https?://[^\s"'<>\\)\]]+`)
)

func isMutatingHTTPMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "POST", "PUT", "PATCH", "DELETE":
		return true
	default:
		return false
	}
}

// statefulAction is the host classification of one HTTP-ish tool call. A
// mutating request only requires a baseline and mutation lease on the host it
// actually mutates; read-only requests in the same race are not charged.
type statefulAction struct {
	hosts         []string
	mutationHosts []string
	mutating      bool
}

func (a *statefulAction) addHost(host string) {
	h := canonicalHost(host)
	if h == "" {
		return
	}
	for _, existing := range a.hosts {
		if existing == h {
			return
		}
	}
	a.hosts = append(a.hosts, h)
}

func (a *statefulAction) addMutationHost(host string) {
	h := canonicalHost(host)
	if h == "" {
		return
	}
	a.mutating = true
	for _, existing := range a.mutationHosts {
		if existing == h {
			return
		}
	}
	a.mutationHosts = append(a.mutationHosts, h)
}

type wireRequestShape struct {
	Method string `json:"method"`
	URL    string `json:"url"`
}

func classifyWireHTTPAction(toolName string, input json.RawMessage) (statefulAction, error) {
	var action statefulAction
	if len(input) == 0 {
		return action, fmt.Errorf("%s input is missing", toolName)
	}
	addRequest := func(method, rawURL string) error {
		method = strings.ToUpper(strings.TrimSpace(method))
		if method == "" {
			method = "GET"
		}
		rawURL = strings.TrimSpace(rawURL)
		if rawURL == "" {
			return fmt.Errorf("%s request URL is missing", toolName)
		}
		u, err := url.Parse(rawURL)
		if err != nil {
			return fmt.Errorf("%s request has an invalid URL: %w", toolName, err)
		}
		if u.User != nil {
			return fmt.Errorf("%s request URL must not carry user info", toolName)
		}
		if s := strings.ToLower(u.Scheme); s != "http" && s != "https" {
			return fmt.Errorf("%s request URL must use http or https", toolName)
		}
		t, ok := NormalizeTarget(rawURL)
		if !ok || t.Host == "" {
			return fmt.Errorf("%s request has an unreadable target host %q", toolName, rawURL)
		}
		action.addHost(t.Host)
		switch method {
		case "GET", "HEAD", "OPTIONS":
		default:
			action.addMutationHost(t.Host)
		}
		return nil
	}
	if toolName == "RawHTTP" {
		var raw wireRequestShape
		if err := json.Unmarshal(input, &raw); err != nil {
			return action, fmt.Errorf("invalid RawHTTP input: %w", err)
		}
		if err := addRequest(raw.Method, raw.URL); err != nil {
			return action, err
		}
		return action, nil
	}
	var raw struct {
		Requests []wireRequestShape `json:"requests"`
		Single   *wireRequestShape  `json:"single"`
		Count    int                `json:"count"`
		Mode     string             `json:"mode"`
	}
	if err := json.Unmarshal(input, &raw); err != nil {
		return action, fmt.Errorf("invalid RaceHTTP input: %w", err)
	}
	switch strings.TrimSpace(raw.Mode) {
	case "", "last_byte_h1", "h2_single_packet":
	default:
		return action, fmt.Errorf("RaceHTTP has unknown mode %q", raw.Mode)
	}
	if len(raw.Requests) > 0 && raw.Single != nil {
		return action, fmt.Errorf("RaceHTTP must pass either requests or single, not both")
	}
	if len(raw.Requests) > 0 {
		if len(raw.Requests) < 2 || len(raw.Requests) > 32 {
			return action, fmt.Errorf("RaceHTTP requests must contain 2..32 requests, got %d", len(raw.Requests))
		}
		for _, r := range raw.Requests {
			if err := addRequest(r.Method, r.URL); err != nil {
				return action, err
			}
		}
		return action, nil
	}
	if raw.Single == nil {
		return action, fmt.Errorf("RaceHTTP requests or single is required")
	}
	n := raw.Count
	if n == 0 {
		n = 2
	}
	if n < 2 || n > 32 {
		return action, fmt.Errorf("RaceHTTP count must be 2..32, got %d", n)
	}
	if err := addRequest(raw.Single.Method, raw.Single.URL); err != nil {
		return action, err
	}
	return action, nil
}

func classifyHTTPActionDetailed(toolName string, input json.RawMessage, renderedText string, explicitMethod string) (statefulAction, error) {
	if toolName == "RawHTTP" || toolName == "RaceHTTP" {
		return classifyWireHTTPAction(toolName, input)
	}
	hosts, mutating := classifyHTTPActionOther(toolName, input, renderedText, explicitMethod)
	action := statefulAction{hosts: hosts, mutating: mutating}
	if mutating {
		action.mutationHosts = append([]string(nil), hosts...)
	}
	return action, nil
}

// ClassifyHTTPAction extracts target hosts and whether the action performs a
// mutating HTTP request across WebFetch, Bash/shell tools, and custom tools
// (including runScriptTool). RawHTTP/RaceHTTP are classified only from their
// declared URL fields; invalid wire input returns no hosts and mutating=true so
// legacy callers fail closed.
func ClassifyHTTPAction(toolName string, input json.RawMessage, renderedText string, explicitMethod string) (hosts []string, mutating bool) {
	action, err := classifyHTTPActionDetailed(toolName, input, renderedText, explicitMethod)
	if err != nil {
		return nil, true
	}
	return action.hosts, action.mutating
}

func classifyHTTPActionOther(toolName string, input json.RawMessage, renderedText string, explicitMethod string) (hosts []string, mutating bool) {
	seen := map[string]bool{}
	addHost := func(h string) {
		h = canonicalHost(h)
		if h == "" || seen[h] {
			return
		}
		seen[h] = true
		hosts = append(hosts, h)
	}

	if len(input) > 0 {
		for _, t := range ExtractTargets(toolName, input) {
			addHost(t.Host)
		}
	}
	if renderedText != "" {
		var l targetList
		l.scan(renderedText)
		for _, t := range l.targets {
			addHost(t.Host)
		}
		for _, raw := range scriptURLRe.FindAllString(renderedText, 16) {
			if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
				addHost(u.Hostname())
			}
		}
	}

	if explicitMethod != "" {
		mutating = isMutatingHTTPMethod(explicitMethod)
		return hosts, mutating
	}

	switch toolName {
	case "WebFetch":
		var in struct {
			Method string `json:"method"`
		}
		_ = json.Unmarshal(input, &in)
		mutating = isMutatingHTTPMethod(in.Method)
	default:
		text := renderedText
		if text == "" && len(input) > 0 {
			text = string(input)
		}
		mutating = mutatingMethodFlagRe.MatchString(text) ||
			mutatingBodyFlagRe.MatchString(text) ||
			curlAttachedBodyRe.MatchString(text) ||
			mutatingScriptCallRe.MatchString(text)
	}
	return hosts, mutating
}

// CheckStatefulTool enforces the pre-mutation baseline gate and per-(task, host)
// mutation lease using the StatefulTargetGuard and StatefulActor on ctx.
func CheckStatefulTool(ctx context.Context, toolName string, input json.RawMessage, renderedText string, explicitMethod string) error {
	return checkStatefulTool(ctx, toolName, input, renderedText, explicitMethod, 0)
}

// CheckStatefulToolWait is CheckStatefulTool plus a server-side wait on a held
// mutation lease, so a Bash mutation does not have to bounce back to the model
// for a retry. maxWait<=0 keeps the non-blocking behavior.
func CheckStatefulToolWait(ctx context.Context, toolName string, input json.RawMessage, renderedText string, explicitMethod string, maxWait time.Duration) error {
	return checkStatefulTool(ctx, toolName, input, renderedText, explicitMethod, maxWait)
}

func checkStatefulTool(ctx context.Context, toolName string, input json.RawMessage, renderedText string, explicitMethod string, maxWait time.Duration) error {
	if !StatefulGuardEnabled() {
		return nil
	}
	g := StatefulGuardFromContext(ctx)
	actor, ok := StatefulActorFromContext(ctx)
	if g == nil || !ok {
		return nil
	}
	g.Heartbeat(actor.TaskID, actor.IntentID)
	action, err := classifyHTTPActionDetailed(toolName, input, renderedText, explicitMethod)
	if err != nil {
		return fmt.Errorf("cannot verify %s request for stateful execution: %w", toolName, err)
	}
	if len(action.mutationHosts) == 0 {
		return nil
	}
	for _, h := range action.mutationHosts {
		if !g.HasBaseline(actor.TaskID, h) {
			return fmt.Errorf("pre-mutation baseline required for host %s: perform a read-only GET baseline before mutating state", h)
		}
	}
	for _, h := range action.mutationHosts {
		acquired, st := g.AcquireMutationLeaseStatus(actor.TaskID, h, actor.IntentID)
		if !acquired && maxWait > 0 {
			res := g.WaitForMutationLease(ctx, actor.TaskID, h, actor.IntentID, maxWait, 300*time.Millisecond)
			acquired, st = res.Acquired, LeaseStatus{HolderIntentID: res.HolderIntentID, AgeSeconds: res.AgeSeconds, LastHeartbeatAgeSeconds: res.LastHeartbeatAgeSeconds, TTLSeconds: res.TTLSeconds}
		}
		if !acquired {
			return fmt.Errorf(
				"mutation lease for host %s is held by intent #%d (held %ds, last heartbeat %ds ago, ttl %ds); "+
					"call lease_status or wait_for_lease (never sleep in Bash), do read-only work on this host, or report blocked if it remains stuck",
				h, st.HolderIntentID, st.AgeSeconds, st.LastHeartbeatAgeSeconds, st.TTLSeconds,
			)
		}
	}
	return nil
}

// CheckStatefulBaseline enforces only the pre-mutation baseline check. Wire
// tools use it in the pre-tool hook so a malformed or later rejected call
// cannot acquire a host lease before the tool validates batch shape and egress;
// the tool handler runs CheckStatefulTool after validation and acquires leases.
func CheckStatefulBaseline(ctx context.Context, toolName string, input json.RawMessage, renderedText string, explicitMethod string) error {
	if !StatefulGuardEnabled() {
		return nil
	}
	g := StatefulGuardFromContext(ctx)
	actor, ok := StatefulActorFromContext(ctx)
	if g == nil || !ok {
		return nil
	}
	g.Heartbeat(actor.TaskID, actor.IntentID)
	action, err := classifyHTTPActionDetailed(toolName, input, renderedText, explicitMethod)
	if err != nil {
		return fmt.Errorf("cannot verify %s request for stateful execution: %w", toolName, err)
	}
	for _, h := range action.mutationHosts {
		if !g.HasBaseline(actor.TaskID, h) {
			return fmt.Errorf("pre-mutation baseline required for host %s: perform a read-only GET baseline before mutating state", h)
		}
	}
	return nil
}

// StartStatefulHeartbeat keeps the actor's mutation leases fresh while a long
// operation is in flight. The returned stop function must be called when the
// operation finishes; it does nothing when the guard or actor is absent.
func StartStatefulHeartbeat(ctx context.Context) func() {
	noop := func() {}
	if !StatefulGuardEnabled() {
		return noop
	}
	g := StatefulGuardFromContext(ctx)
	actor, ok := StatefulActorFromContext(ctx)
	if g == nil || !ok {
		return noop
	}
	interval := g.EffectiveTTL() / 3
	if interval <= 0 || interval > 30*time.Second {
		interval = 30 * time.Second
	}
	if interval < 50*time.Millisecond {
		interval = 50 * time.Millisecond
	}
	stopCh := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-stopCh:
				return
			case <-ticker.C:
				g.Heartbeat(actor.TaskID, actor.IntentID)
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			close(stopCh)
			<-done
		})
	}
}

// RecordStatefulReadOnly records a baseline snapshot for each host touched by a
// completed non-mutating HTTP call, and refreshes the holder's heartbeat.
func RecordStatefulReadOnly(ctx context.Context, toolName string, input json.RawMessage, renderedText string, explicitMethod string) {
	if !StatefulGuardEnabled() {
		return
	}
	g := StatefulGuardFromContext(ctx)
	actor, ok := StatefulActorFromContext(ctx)
	if g == nil || !ok {
		return
	}
	g.Heartbeat(actor.TaskID, actor.IntentID)
	action, err := classifyHTTPActionDetailed(toolName, input, renderedText, explicitMethod)
	if err != nil || action.mutating || len(action.hosts) == 0 {
		return
	}
	for _, h := range action.hosts {
		g.RecordBaseline(actor.TaskID, h)
	}
}
