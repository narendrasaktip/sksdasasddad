package llmpool

import (
	"context"
	"fmt"
	"testing"
)

func TestShouldFailoverTreatsProviderTimeoutAsProfileFailure(t *testing.T) {
	providerTimeout := fmt.Errorf("request failed: %w", context.DeadlineExceeded)
	if !shouldFailover(context.Background(), providerTimeout) {
		t.Fatal("provider-side deadline exceeded must fail over and trip the breaker")
	}
	// A task-budget deadline (ctx expired) is not the profile's fault.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if shouldFailover(ctx, providerTimeout) {
		t.Fatal("expired caller context must not fail over")
	}
	if shouldFailover(context.Background(), fmt.Errorf("request failed: %w", context.Canceled)) {
		t.Fatal("cancellation must not fail over")
	}
}
