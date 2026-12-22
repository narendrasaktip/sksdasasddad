package agent

import (
	"strings"
	"testing"
)

func TestAdviserConfigFromEnvOffByDefault(t *testing.T) {
	t.Setenv("ARTEX_MENTOR_ENABLED", "")
	t.Setenv("ARTEX_REFLECTOR_ENABLED", "")
	cfg := AdviserConfigFromEnv(nil)
	if cfg.Enabled || cfg.ReflectorEnabled {
		t.Fatalf("adviser defaults must be off: %+v", cfg)
	}
	if cfg.SameToolLimit != 20 || cfg.TotalToolLimit != 40 {
		t.Fatalf("default limits = %d/%d, want 20/40", cfg.SameToolLimit, cfg.TotalToolLimit)
	}
	t.Setenv("ARTEX_MENTOR_ENABLED", "true")
	t.Setenv("ARTEX_MENTOR_SAME_TOOL_LIMIT", "5")
	t.Setenv("ARTEX_MAX_GENERAL_AGENT_TOOL_CALLS", "12")
	if cfg = AdviserConfigFromEnv(nil); !cfg.Enabled || cfg.SameToolLimit != 5 {
		t.Fatalf("env config not applied: %+v", cfg)
	}
	if got := generalAgentToolLimit(); got != 12 {
		t.Fatalf("general limit = %d, want 12", got)
	}
}

func TestMalformedToolFailureDetection(t *testing.T) {
	for _, s := range []string{
		`Error: invalid tool input: input: missing required property "url"`,
		`Error: unknown tool "list_task_findings"`,
		`invalid arguments: expected object`,
	} {
		if !isMalformedToolFailure(s, true) {
			t.Errorf("not detected: %q", s)
		}
	}
	if isMalformedToolFailure("connection refused", true) {
		t.Fatal("network error must not be treated as malformed tool call")
	}
	if isMalformedToolFailure("invalid tool input", false) {
		t.Fatal("successful result must not be treated as failure")
	}
}

func TestAdviserPromptIncludesTriggerAndScopeGuard(t *testing.T) {
	p := adviserPrompt("same tool called 20 times", "Bash", 20, "use Bash curl ...")
	for _, want := range []string{"same tool called 20 times", "Bash", "20", "Recent tool history"} {
		if !strings.Contains(p, want) {
			t.Fatalf("prompt missing %q: %q", want, p)
		}
	}
	if !strings.Contains(adviserSystemPrompt, "Never authorize targets") {
		t.Fatal("adviser system prompt missing scope guard")
	}
}
