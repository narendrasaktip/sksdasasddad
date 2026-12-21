package agent

import (
	"testing"
	"time"
)

func TestCompactorFailureBackoff(t *testing.T) {
	c := NewCompactor(nil, "test-model")
	c.failCooldown = time.Minute
	if !c.tryStart(7) {
		t.Fatal("first compaction must start")
	}
	c.finish(7, true)
	if c.tryStart(7) {
		t.Fatal("failed compaction must respect failure backoff")
	}
	c.mu.Lock()
	c.failUntil[7] = time.Now().Add(-time.Second)
	c.lastRun[7] = time.Now().Add(-2 * time.Minute)
	c.mu.Unlock()
	if !c.tryStart(7) {
		t.Fatal("compaction must start again after failure backoff expires")
	}
	c.finish(7, false)
	c.mu.Lock()
	_, hasFail := c.failUntil[7]
	c.mu.Unlock()
	if hasFail {
		t.Fatal("successful compaction must clear failure backoff")
	}
}
