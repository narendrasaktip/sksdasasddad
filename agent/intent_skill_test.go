package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// intentSkillDirective is the only place the planner's skill choice reaches the
// worker's launch message; a silent regression here makes every intent generic.
func TestIntentSkillDirective(t *testing.T) {
	load := func(payload string) string {
		return intentSkillDirective(&db.Node{ID: 1, Payload: json.RawMessage(payload)})
	}
	if got := load(`{"summary":"x","skill":"sqli"}`); !strings.Contains(got, `"sqli"`) {
		t.Errorf("explicit skill not named: %q", got)
	}
	if got := load(`{"summary":"x","lane":"payment-gateway"}`); !strings.Contains(got, `"payment-gateway"`) {
		t.Errorf("lane fallback not applied: %q", got)
	}
	// Explicit skill outranks the lane's covering skill.
	if got := load(`{"skill":"waf-bypass","lane":"payment-gateway"}`); !strings.Contains(got, `"waf-bypass"`) {
		t.Errorf("explicit skill lost to lane: %q", got)
	}
	for _, p := range []string{`{"summary":"x"}`, `{}`, `not json`} {
		if got := load(p); got != "" {
			t.Errorf("payload %s should add nothing, got %q", p, got)
		}
	}
	if got := intentSkillDirective(nil); got != "" {
		t.Errorf("nil intent should add nothing, got %q", got)
	}
}
