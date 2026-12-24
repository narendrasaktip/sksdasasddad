package agent

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestFrontierCapRejectsLowPriorityWhenSaturated(t *testing.T) {
	t.Setenv(frontierCapEnv, "2")
	store := testDB(t).Exploration(mustCreateExploration(t))
	tsx := NewToolSet(store, "planner")

	add := func(body string) string {
		res, err := tsx.addIntent().Call(t.Context(), json.RawMessage(body), nil)
		if err != nil {
			t.Fatalf("call: %v", err)
		}
		return res.Flatten()
	}

	// Two low-priority intents fill the cap.
	for i := 0; i < 2; i++ {
		if out := add(`{"summary":"probe endpoint /a` + string(rune('0'+i)) + ` for auth bypass","priority":5}`); strings.Contains(out, `"errors"`) {
			t.Fatalf("intent %d rejected below cap: %s", i, out)
		}
	}
	// Third low-priority intent is rejected with the saturation message.
	out := add(`{"summary":"probe endpoint /c for auth bypass","priority":5}`)
	if !strings.Contains(out, "frontier saturated") || !strings.Contains(out, "cap 2") {
		t.Fatalf("expected saturation rejection, got %s", out)
	}
	// A priority 8-10 finding/chain follow-up is still accepted while saturated.
	if out := add(`{"summary":"exploit confirmed finding on /a","priority":9}`); strings.Contains(out, `"errors"`) {
		t.Fatalf("priority 9 follow-up rejected while saturated: %s", out)
	}
}

func TestFrontierCapDefault(t *testing.T) {
	t.Setenv(frontierCapEnv, "")
	if got := frontierCap(); got != frontierCapDefault {
		t.Fatalf("default cap = %d, want %d", got, frontierCapDefault)
	}
	t.Setenv(frontierCapEnv, "0")
	if got := frontierCap(); got != frontierCapDefault {
		t.Fatalf("invalid cap fell through: %d", got)
	}
	t.Setenv(frontierCapEnv, "40")
	if got := frontierCap(); got != 40 {
		t.Fatalf("env cap = %d, want 40", got)
	}
}
