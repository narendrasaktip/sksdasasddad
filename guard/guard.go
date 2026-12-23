// Package guard implements the safety boundary layer (docs §11): an audit log,
// user-configured intercept-rule evaluation, and Observer/G5 failure attribution.
// Every tool call passes through the PreToolUse hook before executing.
// (The RoE authorization-scope mechanism was removed; a replacement may be added
// later.) Destructive/exfil gating is no longer hard-coded here — it lives in the
// DB intercept rules (seeded as ordinary [built-in] rules, so users can disable or
// delete them), evaluated via applyIntercept.
package guard

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/security/audit"
	"github.com/Autumn-27/artex/security/policy"
	"github.com/Autumn-27/norma/hook"
)

// leaseWait bounds the automatic wait for a held mutation lease before the
// tool is blocked; the model only retries on a real timeout. 45s was shorter
// than a typical sqlmap/nuclei run against the same host, so a worker bounced
// back to the model and burned a turn on a lease that was about to free itself.
// 120s matches intercept.DefaultLeaseWait and still sits under the 300s cap.
const leaseWait = 120 * time.Second

// AuditEntry records one gated tool call.
type AuditEntry struct {
	TS      int64  `json:"ts"`
	Tool    string `json:"tool"`
	Action  string `json:"action"` // allow|block
	Reason  string `json:"reason,omitempty"`
	Command string `json:"command,omitempty"`
}

// Guard enforces the side-effect policy via agent-core hooks.
type Guard struct {
	mu          sync.Mutex
	audit       []AuditEntry
	attrib      map[string]int // failure attribution counts (Observer / G5)
	reg         *hook.Registry
	interceptor *intercept.Interceptor // optional; nil disables user-configured rules
	targetOnly  bool                   // planner / main agent: built-in deny rules and target gate only, no user rules, no judge, no audit ring
	gate        targetGate             // the target gate; nil without an interceptor

	risk   RiskAssessor    // optional; nil disables risk assessment
	events *audit.Recorder // optional; nil disables behaviour events
	taint  *policy.Taint   // optional; shared untrusted-content tracker
	// egressEnforce / egressAllowsAll mirror the outbound policy so a tool that
	// bypasses the proxy choke point can be refused instead of silently leaking.
	egressEnforce   atomic.Bool
	egressAllowsAll atomic.Bool
	// emergencyStop freezes every tool call (the kill switch). Checked first so a
	// running task cannot slip a call through while the operator is stopping it.
	emergencyStop   atomic.Bool
	emergencyStopFn func() bool
	// onQuarantine pauses the whole task when a Critical assessment fires. nil =
	// no quarantine handler (the call is still blocked, the task keeps running).
	onQuarantine func(taskID, reason string)
}

// RiskAssessor is the risk engine as the guard sees it. It is an interface so
// tests can supply a stub without a database.
type RiskAssessor interface {
	Assess(ctx context.Context, tool string, input []byte) *policy.Assessment
}

// WithRisk wires the risk evaluator into the guard chain.
func (g *Guard) WithRisk(r RiskAssessor) *Guard { g.risk = r; return g }

// WithQuarantine installs the handler that pauses a task on a Critical verdict.
func (g *Guard) WithQuarantine(fn func(taskID, reason string)) *Guard {
	g.onQuarantine = fn
	return g
}

// WithAudit wires the behaviour-event recorder into the guard.
func (g *Guard) WithAudit(r *audit.Recorder) *Guard { g.events = r; return g }

// WithTaint shares the untrusted-content tracker with the guard so a flagged
// tool result taints the task and escalates later calls.
func (g *Guard) WithTaint(t *policy.Taint) *Guard { g.taint = t; return g }

// WithEgressPolicy mirrors the proxy policy onto the guard. When enforcing and
// the allowlist is not `*`, tools that do not go through the proxy are refused.
func (g *Guard) WithEgressPolicy(enforce, allowsAll bool) *Guard {
	g.egressEnforce.Store(enforce)
	g.egressAllowsAll.Store(allowsAll)
	return g
}

// WithEmergencyStop mirrors the operator kill switch. When set, every tool call
// is refused until the switch is cleared.
func (g *Guard) WithEmergencyStop(stop bool) *Guard { g.emergencyStop.Store(stop); return g }

// WithEmergencyStopFunc reads the kill switch live, so a long-running task's
// existing guard sees the operator's change on its next call instead of
// requiring the task to be rebuilt.
func (g *Guard) WithEmergencyStopFunc(fn func() bool) *Guard {
	g.emergencyStopFn = fn
	return g
}

// New creates a Guard without user-configured intercept rules (used for pentest
// tasks where the Interceptor is not yet available).
func New() *Guard { return newGuard(nil) }

// NewWithInterceptor creates a Guard with user-configured intercept rules.
func NewWithInterceptor(ic *intercept.Interceptor) *Guard { return newGuard(ic) }

// NewTargetOnly creates the Guard for the planner and the main agent. Their tool
// calls pass through the built-in deny rules and the target gate only: the user
// intercept rules and the fallback judge are not extended to them, and their
// calls that pass are not written to the audit ring (which keeps the worker
// history of the task's main Guard).
func NewTargetOnly(ic *intercept.Interceptor) *Guard {
	g := &Guard{attrib: map[string]int{}, interceptor: ic, targetOnly: true}
	g.setGate(ic)
	g.reg = hook.NewRegistry().On(hook.PreToolUse, g.preToolUse)
	return g
}

func newGuard(ic *intercept.Interceptor) *Guard {
	g := &Guard{attrib: map[string]int{}, interceptor: ic}
	g.setGate(ic)
	g.reg = hook.NewRegistry().
		On(hook.PreToolUse, g.preToolUse).
		On(hook.PostToolUse, g.postToolUse)
	return g
}

// setGate wires the interceptor in as the target gate. A nil interceptor leaves
// the gate unset rather than set to an interface that holds a nil pointer.
func (g *Guard) setGate(ic *intercept.Interceptor) {
	if ic != nil {
		g.gate = ic
	}
}

// Hooks returns the hook registry to attach to an agent session.
func (g *Guard) Hooks() *hook.Registry { return g.reg }

func (g *Guard) preToolUse(ctx context.Context, ev hook.Event) hook.Result {
	intercept.TouchStatefulHeartbeat(ctx)
	stopped := g.emergencyStop.Load()
	if g.emergencyStopFn != nil {
		stopped = g.emergencyStopFn()
	}
	if stopped {
		g.emitEvent(ctx, audit.TypeToolBlocked, audit.SeverityCritical, ev.ToolName, map[string]any{
			"reason": "emergency stop is active",
		})
		return g.block(ev.ToolName,
			systemBlockMessage("emergency stop is active: every tool call is frozen until an operator clears it"), "")
	}
	cmd := toolAuditCommand(ev)
	g.emitEvent(ctx, audit.TypeToolRequested, audit.SeverityInfo, ev.ToolName, map[string]any{
		"command": truncate(cmd, 200),
	})
	// web_search uses its own egress path, not the recording proxy, so the
	// allowlist cannot see it. Refuse it while enforcing rather than leave a
	// silent hole in "no unlisted host".
	if ev.ToolName == "web_search" && g.egressEnforce.Load() && !g.egressAllowsAll.Load() {
		g.emitEvent(ctx, audit.TypeToolBlocked, audit.SeverityMedium, ev.ToolName, map[string]any{
			"reason": "web_search bypasses the egress allowlist",
		})
		return g.block(ev.ToolName,
			systemBlockMessage("web_search bypasses the recording proxy while the egress allowlist is enforced; add the search endpoint to the allowlist or use WebFetch"), "")
	}
	// The allowlist only sees HTTP(S) through the recording proxy. Tools that
	// dial their own sockets bypass it entirely, so in enforce mode they are
	// refused rather than silently leaving the guarded path.
	if ev.ToolName == "Bash" && g.egressEnforce.Load() && !g.egressAllowsAll.Load() && usesNonProxyEgress(cmd) {
		g.emitEvent(ctx, audit.TypeToolBlocked, audit.SeverityHigh, ev.ToolName, map[string]any{
			"reason": "non-HTTP egress bypasses the allowlist",
		})
		return g.block(ev.ToolName,
			systemBlockMessage("nc/ssh/dig and similar non-HTTP tools bypass the recording proxy while the egress allowlist is enforced"), "")
	}
	if res, decided := g.assessRisk(ctx, ev); decided {
		if res.Decision == "block" {
			g.emitEvent(ctx, audit.TypeToolBlocked, audit.SeverityHigh, ev.ToolName, map[string]any{
				"reason": truncate(res.Message, 300),
			})
		}
		return res
	}
	res := g.applyIntercept(ctx, ev, cmd)
	if res.Decision == "block" {
		g.emitEvent(ctx, audit.TypeToolBlocked, audit.SeverityMedium, ev.ToolName, map[string]any{
			"reason": truncate(res.Message, 300),
		})
	} else {
		g.emitEvent(ctx, audit.TypeToolAllowed, audit.SeverityInfo, ev.ToolName, nil)
	}
	if g.targetOnly {
		// Not recorded on a pass: the audit ring is for the gated worker and chat
		// calls. A block still writes through block().
		return res
	}
	// Record the final decision only. An allow written before applyIntercept
	// stayed in the ring when the call was later blocked, so Audit() showed a
	// call as allowed that never ran.
	if res.Decision != "block" {
		g.record(ev.ToolName, "allow", "", cmd)
	}
	return res
}

// emitEvent records one guard-side behaviour event. It is a no-op when no
// recorder is wired, so the guard stays usable in tests without a database.
func (g *Guard) emitEvent(ctx context.Context, typ audit.EventType, sev audit.Severity, tool string, attrs map[string]any) {
	if g.events == nil {
		return
	}
	if attrs == nil {
		attrs = map[string]any{}
	}
	attrs["tool"] = tool
	taskID, agentName := taskContext(ctx)
	traceID := audit.TraceFrom(ctx)
	if traceID == "" {
		traceID = audit.NewTraceID()
	}
	g.events.Emit(ctx, &audit.Event{
		TraceID: traceID, TaskID: taskID, Agent: agentName,
		Type: typ, Severity: sev, Attributes: attrs,
	})
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// digestBytes returns a short content hash so a timeline can reference a tool
// result without storing the result itself.
func digestBytes(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// assessRisk runs the risk assessment and turns its verdict into a hook result.
// It reports decided=false when the risk engine is off or has no opinion, so the
// existing rule/judge path runs unchanged.
func (g *Guard) assessRisk(ctx context.Context, ev hook.Event) (hook.Result, bool) {
	if g.risk == nil {
		return hook.Result{}, false
	}
	a := g.risk.Assess(ctx, ev.ToolName, ev.Input)
	if a == nil {
		return hook.Result{}, false
	}
	switch a.Recommended {
	case "block", "quarantine":
		if a.Recommended == "quarantine" {
			if taskID, _ := taskContext(ctx); taskID != "" && g.onQuarantine != nil {
				g.onQuarantine(taskID, a.Reason)
			}
		}
		return g.block(ev.ToolName, systemBlockMessage("risk assessment rated this "+a.Level.String()+": "+a.Reason), ""), true
	case "pause":
		// A High verdict stops the call and hands it to a human through the same
		// approval queue the intercept layer already uses.
		if g.interceptor == nil {
			return g.block(ev.ToolName, systemBlockMessage("high-risk operation needs human approval: "+a.Reason), ""), true
		}
		dec := intercept.Decision{
			Action:  "ask",
			Message: "risk assessment rated this high: " + a.Reason,
		}
		ctx = intercept.WithCall(ctx, ev.ToolName, ev.Input)
		if !g.interceptor.HandleAsk(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input) {
			return g.block(ev.ToolName, systemBlockMessage("human approval not granted (rejected or timed out)"), ""), true
		}
		return hook.Result{}, true
	case "restrict":
		// Medium: allow only tools known to be read-only. An unfamiliar tool (a
		// third-party MCP write, a plugin call) is treated as a side effect, because
		// guessing "probably harmless" is exactly the mistake this gate exists to
		// prevent.
		if !isReadOnlyTool(ev.ToolName) {
			return g.block(ev.ToolName, systemBlockMessage("risk assessment rated this medium; only read-only operations are allowed: "+a.Reason), ""), true
		}
	}
	return hook.Result{}, false
}

// untrustedResultScanSkipped lists platform-internal tools whose result is local
// platform state rather than target/untrusted content.
var untrustedResultScanSkipped = map[string]bool{
	"Skill": true, "record_fact": true, "record_coverage": true,
	"finish_work": true, "wait_for_lease": true, "sleep": true,
	"ask_operator": true, "upsert_hypothesis": true, "report_finding": true,
	"update_finding_report": true, "prove_goal": true, "goal_met": true,
}

// readOnlyTools is the conservative allowlist used by a `restrict` verdict.
var readOnlyTools = map[string]bool{
	"Read": true, "LS": true, "Glob": true, "Grep": true,
	"WebFetch": true, "web_search": true,
	"list_assets": true, "list_findings": true, "list_facts": true,
	"list_companies": true, "graph_overview": true, "get_worker_output": true,
	"task_brief": true, "node_detail": true, "lease_status": true, "egress_status": true,
	"traffic_search": true, "traffic_get": true, "traffic_blob": true, "traffic_messages": true,
	"traffic_surface": true, "traffic_ai_surface": true, "traffic_signals": true, "diff_identity": true,
	"expand_digest": true, "get_intent_context": true, "get_task_node_detail": true,
	// Platform-internal bookkeeping tools: they read or write only local
	// platform state (skill files, the exploration graph, run control), never
	// the target, so a tainted task still needs them to keep working.
	"Skill": true, "record_fact": true, "record_coverage": true,
	"finish_work": true, "wait_for_lease": true, "ask_operator": true,
	"sleep": true, "upsert_hypothesis": true,
}

func isReadOnlyTool(tool string) bool {
	if readOnlyTools[tool] {
		return true
	}
	// Tools named list_/get_/search_ are read-only by convention in this codebase.
	for _, prefix := range []string{"list_", "get_", "search_"} {
		if strings.HasPrefix(tool, prefix) {
			return true
		}
	}
	return false
}

// nonProxyEgressRe matches commands that dial their own sockets instead of
// going through the recording proxy.
var nonProxyEgressRe = regexp.MustCompile(`(?:^|[;&|]\s*)(?:sudo\s+)?(nc|ncat|netcat|socat|ssh|scp|sftp|telnet|dig|nslookup|host)\b`)

func usesNonProxyEgress(command string) bool {
	return nonProxyEgressRe.MatchString(strings.TrimSpace(command))
}

// toolAuditCommand is the shell-command surface for the audit log: Bash and
// shell_open's command, shell_send's text. Other tools record an empty command.
func toolAuditCommand(ev hook.Event) string {
	switch ev.ToolName {
	case "Bash", "shell_open":
		var in struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal(ev.Input, &in)
		return in.Command
	case "shell_send":
		var in struct {
			Text string `json:"text"`
		}
		_ = json.Unmarshal(ev.Input, &in)
		return in.Text
	}
	return ""
}

// targetGate is the approval gate for asset targets, as the guard uses it.
// *intercept.Interceptor implements it.
type targetGate interface {
	CheckTargets(ctx context.Context, scope intercept.TargetScope, toolName string, input []byte) ([]intercept.TargetRequest, intercept.TargetResult)
	RequestTargets(ctx context.Context, scope intercept.TargetScope, toolName string, input []byte, targets []intercept.TargetRequest, ask *intercept.Decision) intercept.TargetResult
}

// targetPasses bounds the request-and-recheck loop of one call: a request that
// was decided in between, or addresses that changed again after an approval,
// send the call back to the pin lookup at most this many times.
const targetPasses = 3

// gateScope returns the target-gate scope of the session, and whether its gate
// is on. With the gate off (the default) no call reaches the gate.
func (g *Guard) gateScope(ctx context.Context) (intercept.TargetScope, bool) {
	scope, ok := intercept.TargetScopeFromContext(ctx)
	return scope, ok && g.gate != nil && scope.Enabled != nil && scope.Enabled()
}

// applyIntercept evaluates user-configured intercept rules against the tool call,
// then the target gate. Both rules and the fallback judge receive the complete
// tool input.
//
// The rules and the judge apply to the enabled tools of a full guard. A
// target-only guard applies the built-in deny rules alone, whether its gate is
// on or off. The target gate applies to every tool call of a session whose gate
// is on: a deny blocks first, before any target request exists; an allow by a
// rule or by the judge does not satisfy the gate; an ask and an unpinned target
// share one approval request.
//
// An ExecuteExtraTool call is decided on the tool it dispatches as well: the
// hook never sees that tool's name, so the rules are evaluated on the inner
// name and input, and the stricter of the wrapper and inner decisions applies.
func (g *Guard) applyIntercept(ctx context.Context, ev hook.Event, cmd string) hook.Result {
	if g.targetOnly && g.interceptor != nil {
		// The planner and the main agent run Bash too (#124, F11): the built-in
		// rules apply to them, before the target gate. User rules and the judge
		// stay with the full guard. A deny blocks outright; an ask goes to the
		// approval page exactly as it does for a worker.
		if dec, ok := g.interceptor.MatchBuiltin(ev.ToolName, ev.Input); ok {
			ctx = intercept.WithCall(ctx, ev.ToolName, ev.Input)
			if dec.Action == "ask" {
				if ctx.Err() != nil {
					return g.block(ev.ToolName, systemBlockMessage("work cancelled; platform safety controls blocked execution"), cmd)
				}
				if !g.interceptor.HandleAsk(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input) {
					return g.block(ev.ToolName, systemBlockMessage("manual approval not granted (user rejected or approval timed out)"), cmd)
				}
				// Fall through: an approved call still meets the target gate and the
				// stateful lease. The rules block below is off for targetOnly, so the
				// decision stays zero and neither is skipped.
			} else {
				g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input, "denied")
				return g.block(ev.ToolName, systemBlockMessage(dec.Message), cmd)
			}
		}
	}
	scope, gated := g.gateScope(ctx)
	// The hook sees ExecuteExtraTool for every deferred custom tool and every MCP
	// tool; the inner name is what actually runs. The rules and the persistence
	// approval must decide on that real call. The wrapper's entry in the tool
	// scope covers everything it dispatches, so a rule keyed on the inner name
	// applies even when the inner name is not listed separately.
	innerTool, innerInput, wrapped := intercept.UnwrapExtraTool(ev.ToolName, ev.Input)
	rules := !g.targetOnly && g.interceptor != nil && g.interceptor.IsToolEnabled(ev.ToolName)
	innerRules := !g.targetOnly && g.interceptor != nil && wrapped &&
		(g.interceptor.IsToolEnabled(ev.ToolName) || g.interceptor.IsToolEnabled(innerTool))
	// Persistence tools and finding-status changes always meet their built-in
	// human approval, in the target-only guard too and independently of the
	// saved enabled-tools list.
	persist := g.interceptor != nil && intercept.IsPersistenceTool(ev.ToolName)
	innerPersist := g.interceptor != nil && wrapped && intercept.IsPersistenceTool(innerTool)
	findingStatus := g.interceptor != nil && intercept.IsFindingStatusTool(ev.ToolName)
	innerFindingStatus := g.interceptor != nil && wrapped && intercept.IsFindingStatusTool(innerTool)
	if !rules && !innerRules && !gated && !persist && !innerPersist && !findingStatus && !innerFindingStatus {
		return hook.Result{}
	}
	ctx = intercept.WithCall(ctx, ev.ToolName, ev.Input)
	// The inner call is considered first; the wrapper's own rules follow. The
	// stricter decision of the two wins, so a wrapper rule can never relax the
	// decision on the tool it runs.
	var d ruleDecision
	if innerPersist {
		dec, ok := g.interceptor.MatchPersistence(innerTool, innerInput)
		d.consider(dec, innerTool, innerInput, ok)
	}
	if innerFindingStatus {
		dec, ok := g.interceptor.MatchFindingStatusApproval(innerTool, innerInput)
		d.consider(dec, innerTool, innerInput, ok)
	}
	if innerRules {
		dec, ok := g.interceptor.Match(innerTool, innerInput)
		d.consider(dec, innerTool, innerInput, ok)
	}
	if persist {
		dec, ok := g.interceptor.MatchPersistence(ev.ToolName, ev.Input)
		d.consider(dec, ev.ToolName, ev.Input, ok)
	}
	if findingStatus {
		dec, ok := g.interceptor.MatchFindingStatusApproval(ev.ToolName, ev.Input)
		d.consider(dec, ev.ToolName, ev.Input, ok)
	}
	if rules {
		if dec, ok := g.interceptor.Match(ev.ToolName, ev.Input); ok {
			d.consider(dec, ev.ToolName, ev.Input, true)
		} else if !d.ok {
			// No rule matched. Ask the LLM fallback judge (if enabled); when it is off
			// or unwired, keep current behavior and allow.
			dec, _ := g.interceptor.Judge(ctx, ev.ToolName, ev.Input)
			d.consider(dec, ev.ToolName, ev.Input, true)
		}
	}
	dec := d.dec
	if dec.Action == "deny" {
		// Note: a deny hit does not block for approval; it directly logs a denied entry (visible on the history / task interception pages).
		g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, d.tool, d.input, "denied")
		return g.block(ev.ToolName, systemBlockMessage(dec.Message), cmd)
	}
	var unpinned []intercept.TargetRequest
	if gated {
		var res intercept.TargetResult
		if unpinned, res = g.gate.CheckTargets(ctx, scope, ev.ToolName, ev.Input); res.Code != "" {
			return g.block(ev.ToolName, TargetBlockMessage(res), cmd)
		}
	}
	var ask *intercept.Decision
	switch dec.Action {
	case "allow":
		// Record explicit rule and model approvals so review details remain auditable.
		g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, d.tool, d.input, "allowed")
	case "ask":
		// If the worker context is already cancelled (task stopped / killed), block
		// immediately without creating a pending record — avoids orphaned DB entries
		// and makes execOne complete fast, reducing the race against drainSynthetic.
		if ctx.Err() != nil {
			return g.block(ev.ToolName, systemBlockMessage("work cancelled; platform safety controls blocked execution"), cmd)
		}
		ask = &dec
	}
	if len(unpinned) > 0 {
		res, merged := g.requestTargets(ctx, scope, ev, unpinned, ask)
		if res.Code != "" {
			return g.block(ev.ToolName, TargetBlockMessage(res), cmd)
		}
		if merged {
			// The approval of the target request answered the ask as well.
			ask = nil
		}
	}
	if ask != nil {
		convID := intercept.ConvIDFromContext(ctx)
		if !g.interceptor.HandleAsk(ctx, convID, dec, d.tool, d.input) {
			return g.block(ev.ToolName, systemBlockMessage("manual approval not granted (user rejected or approval timed out)"), cmd)
		}
	}
	if ev.ToolName == "RawHTTP" || ev.ToolName == "RaceHTTP" {
		// Wire tools acquire leases in their handler after batch and egress
		// validation; the hook still enforces baselines and fails closed on
		// invalid input so a rejected call takes no lease.
		if err := intercept.CheckStatefulBaseline(ctx, ev.ToolName, ev.Input, "", ""); err != nil {
			return g.block(ev.ToolName, systemBlockMessage(err.Error()), cmd)
		}
	} else if err := intercept.CheckStatefulToolWait(ctx, ev.ToolName, ev.Input, "", "", leaseWait); err != nil {
		return g.block(ev.ToolName, systemBlockMessage(err.Error()), cmd)
	}
	return hook.Result{}
}

// actionRank orders a rule action by how restrictive it is.
func actionRank(action string) int {
	switch action {
	case "deny":
		return 3
	case "ask":
		return 2
	case "allow":
		return 1
	}
	return 0
}

// ruleDecision is the winning rule decision of one call, with the tool and the
// input it was decided on: the wrapper (ExecuteExtraTool) or the tool it runs.
type ruleDecision struct {
	dec   intercept.Decision
	tool  string
	input []byte
	ok    bool
}

// consider keeps the stricter decision; on a tie the first one stands.
func (d *ruleDecision) consider(dec intercept.Decision, tool string, input []byte, ok bool) {
	if !ok {
		return
	}
	if !d.ok || actionRank(dec.Action) > actionRank(d.dec.Action) {
		d.dec, d.tool, d.input, d.ok = dec, tool, input, true
	}
}

// requestTargets asks for the approval of the targets no pin covers, waits for
// the decisions, and checks the call again: it runs only if every target is
// covered then. A code in the result blocks the call. merged reports that the
// ask was carried by a request this call created, so it needs no prompt of its
// own.
func (g *Guard) requestTargets(ctx context.Context, scope intercept.TargetScope, ev hook.Event, unpinned []intercept.TargetRequest, ask *intercept.Decision) (res intercept.TargetResult, merged bool) {
	for pass := 0; pass < targetPasses; pass++ {
		if res = g.gate.RequestTargets(ctx, scope, ev.ToolName, ev.Input, unpinned, ask); res.Code != "" {
			return res, merged
		}
		if res.AskMerged {
			merged, ask = true, nil
		}
		if unpinned, res = g.gate.CheckTargets(ctx, scope, ev.ToolName, ev.Input); res.Code != "" || len(unpinned) == 0 {
			return res, merged
		}
	}
	t := unpinned[0]
	return intercept.TargetResult{Code: intercept.TargetApprovalPending, Host: t.Host, Port: t.Port,
		Reason: fmt.Sprintf("the target is still not covered by a pin after %d approval rounds; its addresses changed again", targetPasses)}, merged
}

// targetGuidance tells the model what a target block means for its next step.
var targetGuidance = map[string]string{
	intercept.TargetApprovalPending: "The call was not executed. An approval by the operator is needed and may still arrive: retry the same call later. " +
		"Do not rewrite the command, switch tools or substitute an IP address.",
	intercept.TargetDenied: "The call was not executed. The operator did not approve this target: do not retry it and do not reach it another way.",
	intercept.TargetResolveFailed: "The call was not executed and no approval was requested. " +
		"This is a resolver failure on the platform side, not a block by the target. " +
		"Do not rewrite the command, switch tools or substitute an IP address. Retry the same call later, or report the failure.",
	intercept.TargetRuleBlocked: "The call was not executed and no approval was requested. " +
		"The operator's rules exclude this target: do not reach it another way.",
	intercept.TargetTooMany: "The call was not executed and no approval was requested. Name fewer new targets per call.",
	intercept.TargetGateUnavailable: "The call was not executed. This is a failure on the platform side, not a block by the target. " +
		"Retry the same call later, or report the failure.",
}

// TargetBlockMessage is systemBlockMessage for the target gate: the block code,
// the reason and the target, then what to do about it. A target block is not
// always final (an approval can still arrive, a lookup can succeed later), so
// it does not end with "This operation is forbidden."
func TargetBlockMessage(res intercept.TargetResult) string {
	reason := capBlockReason(res.Reason)
	if res.Host != "" && !strings.Contains(reason, res.Host) {
		target := res.Host
		if res.Port != 0 {
			target = net.JoinHostPort(res.Host, strconv.Itoa(res.Port))
		}
		reason = "target " + target + ": " + reason
	}
	return "[ARTEX platform control, not target defense] " + res.Code + ": " + reason + ". " + targetGuidance[res.Code]
}

// systemBlockMessage frames an intercept block as an ARTEX platform-governance
// decision so the agent does not mistake it for a target-side defense.
//
// The bare reasons ("this tool is forbidden" / "user rejected") read exactly like a WAF/403 on
// the target, so a pentest agent's instinct is to bypass them — rewrite the
// command, swap the payload, re-encode, retry. That is both futile (the platform
// blocks the class of action, not one string) and wrong (it's a policy decision,
// not an obstacle to defeat). This prefix states plainly that the block comes
// from the platform, is not the target's protection, and that the operation is
// forbidden — so the agent pivots to another approach instead of evading it.
// Audit/history rows keep the raw reason (see Interceptor.Log); only the
// model-facing tool_result carries this framing.
func systemBlockMessage(reason string) string {
	return "[ARTEX platform control, not target defense] This call was intercepted by the platform. " +
		"Reason: " + capBlockReason(reason) + ". This operation is forbidden."
}

// BlockMessage is systemBlockMessage for a caller outside the hook (the custom
// tool test endpoint): a rule block reads the same there as it does to a model.
func BlockMessage(reason string) string { return systemBlockMessage(reason) }

// maxBlockReasonRunes bounds the reason a block message carries back to the
// model. Rule messages are operator text and judge or target reasons can embed
// command input, so a reason has no natural bound; 4000 runes keeps every
// realistic reason whole while one oversized reason cannot flood the context.
// Only the model-facing text is capped: Interceptor.Log stores the raw reason.
const maxBlockReasonRunes = 4000

// capBlockReason returns s unchanged when it has at most maxBlockReasonRunes
// runes, and otherwise its first maxBlockReasonRunes runes and a marker.
func capBlockReason(s string) string {
	n := 0
	for i := range s {
		if n == maxBlockReasonRunes {
			return s[:i] + " …(truncated)"
		}
		n++
	}
	return s
}

var reBlocked = regexp.MustCompile(`(?i)\b(403|forbidden|waf|blocked|rate.?limit|429|captcha|denied)\b`)

// postToolUse is the Observer failure-attribution hook (G5): it classifies tool
// results into blocked / error / ok so the planner can change strategy instead
// of giving up at a WAF.
func (g *Guard) postToolUse(ctx context.Context, ev hook.Event) hook.Result {
	intercept.TouchStatefulHeartbeat(ctx)
	if !ev.IsError {
		intercept.RecordStatefulReadOnly(ctx, ev.ToolName, ev.Input, "", "")
	}
	g.emitEvent(ctx, audit.TypeToolCompleted, audit.SeverityInfo, ev.ToolName, map[string]any{
		"error":      ev.IsError,
		"result_len": len(ev.Result),
		"result_sha": digestBytes(ev.Result),
	})
	// Tool results are untrusted data. If they try to instruct the agent, flag the
	// task so its next call is escalated instead of being judged on its own.
	// Platform-internal tools echo only local platform state (a skill file, a
	// graph node, a control ack); scanning those re-taints the task on its own
	// bookkeeping and blocked the agent from even loading a skill. Only a
	// high-confidence injection signal opens the taint; medium signals stay as
	// an audit event without restricting the task.
	if len(ev.Result) > 0 && !untrustedResultScanSkipped[ev.ToolName] {
		if scan := policy.ScanContent(string(ev.Result)); len(scan.Signals) > 0 {
			taskID, _ := taskContext(ctx)
			if g.taint != nil && scan.Level >= policy.LevelHigh {
				g.taint.Mark(taskID, scan.Reason)
			}
			sev := audit.SeverityMedium
			if scan.Level >= policy.LevelHigh {
				sev = audit.SeverityHigh
			}
			ids := make([]string, 0, len(scan.Signals))
			for _, s := range scan.Signals {
				ids = append(ids, s.ID)
			}
			g.emitEvent(ctx, audit.TypeToolUntrusted, sev, ev.ToolName, map[string]any{
				"reason":  "untrusted content: " + scan.Reason,
				"signals": ids,
			})
		}
	}
	if ev.ToolName != "Bash" {
		return hook.Result{}
	}
	class := "ok"
	switch {
	case reBlocked.Match(ev.Result):
		class = "blocked"
	case ev.IsError:
		class = "error"
	}
	g.mu.Lock()
	g.attrib[class]++
	g.mu.Unlock()
	return hook.Result{}
}

// Attributions returns failure-attribution counts (Observer / G5).
func (g *Guard) Attributions() map[string]int {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make(map[string]int, len(g.attrib))
	for k, v := range g.attrib {
		out[k] = v
	}
	return out
}

func (g *Guard) block(tool, reason, cmd string) hook.Result {
	g.record(tool, "block", reason, cmd)
	return hook.Result{Decision: "block", Message: reason}
}

func (g *Guard) record(tool, action, reason, cmd string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.audit = append(g.audit, AuditEntry{TS: time.Now().Unix(), Tool: tool, Action: action, Reason: reason, Command: cmd})
	if len(g.audit) > 2000 {
		g.audit = g.audit[len(g.audit)-2000:]
	}
}

// Audit returns a snapshot of recent gated calls (most recent last).
func (g *Guard) Audit() []AuditEntry {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]AuditEntry, len(g.audit))
	copy(out, g.audit)
	return out
}
