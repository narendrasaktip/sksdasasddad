package agent

import (
	"strings"
	"testing"
)

// A worker waiting on operator input must not stop the planner while any
// independent in-scope direction remains.
func TestPlannerPromptFindsAlternativesBeforeWaitingOnOperator(t *testing.T) {
	for name, text := range map[string]string{
		"plannerDefaultTmpl":    plannerDefaultTmpl,
		"planningRoundContract": planningRoundContract,
	} {
		for _, want := range []string{"operator", "alternat", "independent", "possibilit"} {
			if !strings.Contains(text, want) {
				t.Errorf("%s missing %q", name, want)
			}
		}
	}
}
