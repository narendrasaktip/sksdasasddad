package agent

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestGateConstantAutoStrictAfterThreshold: below the threshold shadow mode
// still flags instead of rejecting; at/above it, a non-read-only intent on the
// gated route is rejected without needing CTF/strict mode.
func TestGateConstantAutoStrictAfterThreshold(t *testing.T) {
	ResetGateConstantStrictMode()
	t.Setenv("ARTEX_GATE_CONSTANT_STRICT", "")
	t.Setenv("ARTEX_CTF_STRICT", "")
	t.Setenv(gateConstantAutoStrictEnv, "3")
	store := testDB(t).Exploration(mustCreateExploration(t))
	tsx := NewToolSet(store, "planner")

	rec := func(path string) GateConstantRecord {
		return GateConstantRecord{Host: "auto.lab.local", Path: path, Status: 403, Length: 100, BodyHash: "h-" + path, SampleCount: 5}
	}
	// Two gate facts: below threshold, shadow flag only.
	for _, path := range []string{"/a", "/b"} {
		if _, err := RecordGateConstantFact(store, 0, rec(path)); err != nil {
			t.Fatal(err)
		}
	}
	summary := `{"summary":"POST a forged payload to https://auto.lab.local/a to trigger forgot-password"}`
	res, err := tsx.addIntent().Call(t.Context(), json.RawMessage(summary), nil)
	if err != nil || !strings.Contains(res.Flatten(), "gate_constant_shadow_warning") {
		t.Fatalf("below threshold should shadow-flag, got err=%v res=%s", err, res.Flatten())
	}

	// Third gate fact crosses the threshold: same intent is now rejected.
	if _, err := RecordGateConstantFact(store, 0, rec("/c")); err != nil {
		t.Fatal(err)
	}
	res, err = tsx.addIntent().Call(t.Context(), json.RawMessage(summary), nil)
	if err != nil || !strings.Contains(res.Flatten(), "gate_constant") || !strings.Contains(res.Flatten(), "blocks another non-read-only intent") {
		t.Fatalf("at threshold expected rejection, got err=%v res=%s", err, res.Flatten())
	}

	// Read-only intent on the gated route stays allowed in auto-strict mode.
	readOnly := `{"summary":"Read-only GET probe of https://auto.lab.local/a to inspect the constant 403 body"}`
	if res, err = tsx.addIntent().Call(t.Context(), json.RawMessage(readOnly), nil); err != nil || res.IsError {
		t.Fatalf("read-only intent rejected in auto-strict mode: err=%v %s", err, res.Flatten())
	}
}

func TestGateConstantAutoStrictThresholdConfig(t *testing.T) {
	t.Setenv(gateConstantAutoStrictEnv, "")
	if got := gateConstantAutoStrictThreshold(); got != gateConstantAutoStrictDefaultN {
		t.Fatalf("default threshold = %d", got)
	}
	t.Setenv(gateConstantAutoStrictEnv, "0")
	if got := gateConstantAutoStrictThreshold(); got != 0 {
		t.Fatalf("threshold 0 should disable auto-strict, got %d", got)
	}
	t.Setenv(gateConstantAutoStrictEnv, "7")
	if got := gateConstantAutoStrictThreshold(); got != 7 {
		t.Fatalf("env threshold = %d, want 7", got)
	}
}
