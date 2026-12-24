package agent

import (
	"context"
	"encoding/json"

	"github.com/Autumn-27/artex/db"
)

// unfollowedFindings returns actionable confirmed findings that have no
// derived_from edge to any intent: the planner recorded a vulnerability (a
// lead to exploit) but never dispatched a direction anchored on it. A live task
// held 2 confirmed findings and 315 intents with zero finding-anchored
// follow-ups, so the leaked payment payload never became an exploitation chain.
func (t *ToolSet) unfollowedFindings() []map[string]any {
	if t == nil || t.ts == nil {
		return nil
	}
	findings, err := t.ts.ListByKind(db.KindFinding, 500)
	if err != nil || len(findings) == 0 {
		return nil
	}
	edges, err := t.ts.Edges(5000)
	if err != nil {
		return nil
	}
	followed := map[int64]bool{}
	for _, e := range edges {
		if e.Rel != db.RelDerivedFrom {
			continue
		}
		followed[e.From] = true
	}
	// A follow-up that is still in flight keeps the finding out of this list;
	// terminal follow-ups do not, so a finding whose follow-up finished without
	// binding traffic is surfaced again with traffic_count=0.
	activeFollow := map[int64]bool{}
	if intents, err := t.ts.ListByKind(db.KindIntent, 1000); err == nil {
		state := make(map[int64]string, len(intents))
		for _, n := range intents {
			state[n.ID] = n.State
		}
		for _, e := range edges {
			if e.Rel != db.RelDerivedFrom {
				continue
			}
			switch state[e.To] {
			case "open", "running", "paused":
				activeFollow[e.From] = true
			}
		}
	}
	// TrafficCount: a finding with 0 bound traffic_refs cannot close a goal via
	// prove_goal (verified live: both task-10 findings had no bindings).
	_ = t.ts.PopulateFindingTrafficIDs(findings)
	var out []map[string]any
	for _, n := range findings {
		if n == nil || n.State != "confirmed" {
			continue
		}
		if findingTriageBlocksGoal(findingPayloadStatus(n)) {
			continue
		}
		if n.TrafficCount > 0 || activeFollow[n.ID] {
			if activeFollow[n.ID] {
				continue
			}
			// A bound finding can still be unprovable (e.g. asset_ids empty): only
			// skip when server-side proof verification says it is provable.
			if check, cerr := t.ts.VerifyFindingProofForNode(context.Background(), n.ID, func(context.Context, string) (bool, error) { return true, nil }); cerr == nil && check != nil && check.Proven {
				continue
			}
		}
		m := compactFinding(n)
		if s, ok := m["summary"].(string); ok {
			m["summary"] = truncOutput(s, 240)
		}
		m["traffic_count"] = n.TrafficCount
		if check, cerr := t.ts.VerifyFindingProofForNode(context.Background(), n.ID, func(context.Context, string) (bool, error) { return true, nil }); cerr == nil && check != nil && !check.Proven {
			m["proof_block"] = check.Reason
		}
		if followed[n.ID] {
			m["previous_followup_done"] = true
		}
		out = append(out, m)
		if len(out) == 10 {
			break
		}
	}
	return out
}

// findingFollowupBlock is the code-owned planner directive for confirmed
// findings that still lack a follow-up direction. It names the data inside the
// untrusted envelope and tells the planner either to prove a goal it already
// satisfies or to dispatch one derived exploit intent.
func (t *ToolSet) findingFollowupBlock(env dataEnvelope) string {
	items := t.unfollowedFindings()
	if len(items) == 0 {
		return ""
	}
	b, _ := json.Marshal(items)
	return "\n\n[Confirmed findings with no follow-up direction] A confirmed finding is a lead to exploit, not an end state. " +
		"For each finding below: if it already proves an unmet goal, call prove_goal with it as the evidence; otherwise dispatch ONE follow-up intent anchored on it " +
		"(parent_ids:[finding_id], priority 9-10) that deepens it toward an unmet goal (reuse the leaked payload/token/secret, turn info disclosure into access/impact, replay the leaked material). " +
		"If traffic_count is 0 the finding has NO bound traffic and prove_goal will refuse it: the follow-up intent must first bind verified captured exchanges (traffic_search → traffic_get → bind_finding_traffic) so the finding can close a goal. " +
		"If proof_block names a missing linked asset (asset_ids empty), the follow-up must also link the affected asset (or re-report with asset_ids) before prove_goal accepts it. " +
		"Data only:\n" + env.wrap("unfollowed_findings", string(b))
}
