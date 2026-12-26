package agent

import (
	"strings"
	"testing"
)

func TestEffectiveCompactionWindowCap(t *testing.T) {
	t.Setenv(workingContextEnv, "")
	if got := effectiveCompactionWindow(200000); got != defaultWorkingContextK*1000 {
		t.Fatalf("default cap: got %d, want %d", got, defaultWorkingContextK*1000)
	}
	// A smaller model window is never raised.
	if got := effectiveCompactionWindow(32000); got != 32000 {
		t.Fatalf("small window must pass through, got %d", got)
	}
	t.Setenv(workingContextEnv, "0")
	if got := effectiveCompactionWindow(200000); got != 200000 {
		t.Fatalf("disabled cap: got %d, want 200000", got)
	}
	t.Setenv(workingContextEnv, "48")
	if got := compactionConfig(0).ContextWindow; got != 48000 {
		t.Fatalf("env cap: compaction window %d, want 48000", got)
	}
}

func TestToolOutputCharsCap(t *testing.T) {
	t.Setenv(toolOutputCharsEnv, "")
	if got := toolOutputCharsCap(); got != defaultToolOutputChars {
		t.Fatalf("default = %d, want %d", got, defaultToolOutputChars)
	}
	t.Setenv(toolOutputCharsEnv, "0")
	if got := toolOutputCharsCap(); got != 0 {
		t.Fatalf("off = %d, want 0 (SDK default)", got)
	}
	t.Setenv(toolOutputCharsEnv, "8000")
	if got := toolOutputCharsCap(); got != 8000 {
		t.Fatalf("env = %d, want 8000", got)
	}
	t.Setenv(toolOutputCharsEnv, "999999")
	if got := toolOutputCharsCap(); got != 30000 {
		t.Fatalf("clamp = %d, want 30000", got)
	}
	t.Setenv(toolOutputCharsEnv, "junk")
	if got := toolOutputCharsCap(); got != defaultToolOutputChars {
		t.Fatalf("junk = %d, want default", got)
	}
}

func TestWorkerDefaultMaxTurns(t *testing.T) {
	t.Setenv(workerMaxTurnsEnv, "")
	if got := workerDefaultMaxTurns(); got != defaultWorkerMaxTurns {
		t.Fatalf("default = %d, want %d", got, defaultWorkerMaxTurns)
	}
	t.Setenv(workerMaxTurnsEnv, "0")
	if got := workerDefaultMaxTurns(); got != 0 {
		t.Fatalf("off = %d, want 0", got)
	}
	t.Setenv(workerMaxTurnsEnv, "25")
	if got := workerDefaultMaxTurns(); got != 25 {
		t.Fatalf("env = %d, want 25", got)
	}
	t.Setenv(workerMaxTurnsEnv, "2")
	if got := workerDefaultMaxTurns(); got != defaultWorkerMaxTurns {
		t.Fatalf("too small = %d, want default", got)
	}
	// A configured agent max_turns still wins over the default.
	w := NewWorker(nil, "m", "/tmp", nil, 0, 30)
	if got := w.turnCap(t.Context()); got != 30 {
		t.Fatalf("configured cap = %d, want 30", got)
	}
	t.Setenv(workerMaxTurnsEnv, "")
	wDefault := NewWorker(nil, "m", "/tmp", nil, 0, 0)
	if got := wDefault.turnCap(t.Context()); got != defaultWorkerMaxTurns {
		t.Fatalf("unconfigured cap = %d, want %d", got, defaultWorkerMaxTurns)
	}
}

func TestContextBudgetBlockInWorkerPrompt(t *testing.T) {
	t.Setenv(workingContextEnv, "")
	got := workerSystem("127.0.0.1:8788", "", "/data", "/data/tasks/1/i1")
	for _, want := range []string{"[Context economy", "Query once, read narrow", "Old tool output is cleared around 96K"} {
		if !strings.Contains(got, want) {
			t.Errorf("worker prompt missing context-economy text %q", want)
		}
	}
}
