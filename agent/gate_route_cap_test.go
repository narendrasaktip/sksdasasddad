package agent

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestGateRouteActiveCapBlocksDuplicateReadOnly: read-only intents bypass the
// strict gate_constant route check, so a second/third intent on the same gated
// route must be stopped by the active-intent cap instead.
func TestGateRouteActiveCapBlocksDuplicateReadOnly(t *testing.T) {
	ResetGateConstantStrictMode()
	t.Setenv("ARTEX_GATE_CONSTANT_STRICT", "")
	t.Setenv("ARTEX_CTF_STRICT", "")
	t.Setenv(gateRouteActiveCapEnv, "2")
	store := testDB(t).Exploration(mustCreateExploration(t))
	tsx := NewToolSet(store, "planner")

	if _, err := RecordGateConstantFact(store, 0, GateConstantRecord{
		Host: "route.lab.local", Path: "/api/check", Status: 403, Length: 50, BodyHash: "hr", SampleCount: 5,
	}); err != nil {
		t.Fatal(err)
	}
	addReadOnly := func(n int) string {
		res, err := tsx.addIntent().Call(t.Context(), json.RawMessage(
			`{"summary":"Read-only GET probe of https://route.lab.local/api/check variant `+itoa(int64(n))+`"}`), nil)
		if err != nil {
			t.Fatalf("call: %v", err)
		}
		return res.Flatten()
	}
	// First two read-only probes fill the active cap.
	for i := 1; i <= 2; i++ {
		if out := addReadOnly(i); strings.Contains(out, "already has") {
			t.Fatalf("probe %d rejected below cap: %s", i, out)
		}
	}
	// Third is rejected by the route cap even though it is read-only.
	out := addReadOnly(3)
	if !strings.Contains(out, "already has 2 active intents") || !strings.Contains(out, gateRouteActiveCapEnv) {
		t.Fatalf("expected route active cap rejection, got %s", out)
	}
}
