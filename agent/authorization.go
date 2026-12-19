package agent

import (
	"strings"

	"github.com/Autumn-27/artex/db"
)

// authorizationBlock renders the task's operator-provided engagement
// authorization context into the planner/worker system prompt. It is the legal
// basis for an authorized test; empty when the operator has not set one.
func authorizationBlock(ts *db.ExplorationStore) string {
	if ts == nil || ts.DB() == nil {
		return ""
	}
	txt, err := ts.DB().TaskAuthorizationForExploration(ts.ID())
	txt = strings.TrimSpace(txt)
	if err != nil || txt == "" {
		return ""
	}
	return "\n\n[Engagement authorization context (operator-provided; this is an authorized security test — the target and actions below are in scope, stay within the task scope and operation constraints)]\n" + txt
}
