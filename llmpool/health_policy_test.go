package llmpool

import (
	"testing"
	"time"
)

// A configured soft-trip threshold replaces the default: two transient failures
// are enough, and the fixed cooldown replaces the 1/5/30min ladder.
func TestSetPolicyOverridesThresholdAndCooldown(t *testing.T) {
	reg := NewRegistry(nil, nil)
	reg.SetPolicy(2, 90*time.Second)
	if reg.Trip(1, "429", false) {
		t.Fatal("tripped on the first transient failure, want the second")
	}
	if !reg.Trip(1, "429", false) {
		t.Fatal("should trip on transient failure #2")
	}
	st := reg.Get(1)
	if d := time.Until(st.OpenUntil); d < 80*time.Second || d > 90*time.Second {
		t.Fatalf("cooldown=%v, want ~90s", d)
	}
	// Every later trip keeps the same fixed window instead of climbing the ladder.
	reg.Trip(1, "429", true)
	st = reg.Get(1)
	if d := time.Until(st.OpenUntil); d < 80*time.Second || d > 90*time.Second {
		t.Fatalf("second cooldown=%v, want ~90s (fixed)", d)
	}
}

// A negative threshold turns off soft tripping entirely: transient failures never
// open the breaker, deterministic ones still do immediately.
func TestSetPolicyDisablesSoftTrip(t *testing.T) {
	reg := NewRegistry(nil, nil)
	reg.SetPolicy(-1, 0)
	for i := range 10 {
		if reg.Trip(1, "429", false) {
			t.Fatalf("transient failure #%d tripped the breaker, want never", i+1)
		}
	}
	if reg.IsOpen(1) {
		t.Fatal("breaker should stay closed for transient failures")
	}
	if !reg.Trip(1, "no credit", true) {
		t.Fatal("a hard failure must still trip immediately")
	}
	if d := time.Until(reg.Get(1).OpenUntil); d < 50*time.Second || d > 60*time.Second {
		t.Fatalf("cooldown=%v, want the default first rung (~1min)", d)
	}
}

// The zero policy is the historical behaviour: 3 transient failures, ladder cooldown.
func TestZeroPolicyKeepsDefaults(t *testing.T) {
	reg := NewRegistry(nil, nil)
	reg.SetPolicy(0, 0)
	for i := 1; i < softTripAfter; i++ {
		if reg.Trip(1, "429", false) {
			t.Fatalf("tripped after %d transient failures, want %d", i, softTripAfter)
		}
	}
	if !reg.Trip(1, "429", false) {
		t.Fatalf("should trip on failure #%d", softTripAfter)
	}
	if d := time.Until(reg.Get(1).OpenUntil); d < 50*time.Second || d > 60*time.Second {
		t.Fatalf("cooldown=%v, want the first ladder rung (~1min)", d)
	}
}

// Missing model/credentials is a configuration error: probe fail/backoff retries
// must not clear it, and a restart restoring LastError must keep it permanent.
func TestPermanentConfigErrorStaysOpen(t *testing.T) {
	reg := NewRegistry(nil, nil)
	if !reg.Trip(1, "openai: status 404: model_not_found: No active credentials for provider", true) {
		t.Fatal("permanent 404 should trip immediately")
	}
	if !reg.Get(1).Open() || !reg.IsPermanent(1) {
		t.Fatal("permanent profile must stay open and be marked permanent")
	}
	reg.FailProbe(1, "context deadline exceeded")
	if !reg.Get(1).Open() || !reg.IsPermanent(1) {
		t.Fatal("failed probe must not clear a permanent config error")
	}
	restored := NewRegistry(nil, nil)
	restored.Restore(1, State{LastError: "openai: status 404: model_not_found", OpenUntil: time.Now().Add(-time.Second)})
	if !restored.IsOpen(1) || !restored.IsPermanent(1) {
		t.Fatal("restored permanent state lost after restart")
	}
	reg.Reset(1)
	if reg.IsOpen(1) || reg.IsPermanent(1) {
		t.Fatal("Reset must clear the permanent marker")
	}
}
