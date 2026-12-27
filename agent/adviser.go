package agent

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/norma/llm"
)

// ErrToolCallLimit is returned when one agent run exceeds its per-run tool-call
// hard cap. The cap stops runaway loops even when budgets are unlimited.
var ErrToolCallLimit = errors.New("agent tool-call limit reached")

const (
	defaultGeneralToolCallLimit = 100
	defaultLimitedToolCallLimit = 20
	// Planner rounds dispatch intents/facts/findings in bulk; the generic
	// 20-call cap was hit repeatedly on large graphs. A separate knob lets the
	// planner finish a round while keeping the stricter cap for other limited
	// agents.
	defaultPlannerToolCallLimit = 40
	adviserDefaultTimeout       = 20 * time.Second
)

// AdviserConfig drives the optional Mentor/Reflector layer. It is off by
// default; when enabled the mentor reviews repeated tool calls and the
// reflector gives guidance after repeated malformed tool calls.
type AdviserConfig struct {
	Enabled          bool
	ReflectorEnabled bool
	SameToolLimit    int
	TotalToolLimit   int
	Timeout          time.Duration
	Provider         llm.Provider
}

type adviserConfigKey struct{}

func WithAdviserConfig(ctx context.Context, cfg AdviserConfig) context.Context {
	return context.WithValue(ctx, adviserConfigKey{}, cfg)
}

func adviserConfigFromContext(ctx context.Context) AdviserConfig {
	cfg, _ := ctx.Value(adviserConfigKey{}).(AdviserConfig)
	return cfg
}

func envBoolDefault(key string, def bool) bool {
	v, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(v) == "" {
		return def
	}
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	}
	return def
}

func envIntRange(key string, def, lo, hi int) int {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < lo || n > hi {
		return def
	}
	return n
}

// AdviserConfigFromEnv builds the mentor configuration for one agent run.
// Provider may be nil; the layer stays inert in that case.
func AdviserConfigFromEnv(prov llm.Provider) AdviserConfig {
	return AdviserConfig{
		Enabled:          envBoolDefault("ARTEX_MENTOR_ENABLED", false),
		ReflectorEnabled: envBoolDefault("ARTEX_REFLECTOR_ENABLED", false),
		SameToolLimit:    envIntRange("ARTEX_MENTOR_SAME_TOOL_LIMIT", 20, 2, 500),
		TotalToolLimit:   envIntRange("ARTEX_MENTOR_TOTAL_TOOL_LIMIT", 40, 2, 2000),
		Timeout:          adviserDefaultTimeout,
		Provider:         prov,
	}
}

func generalAgentToolLimit() int {
	return envIntRange("ARTEX_MAX_GENERAL_AGENT_TOOL_CALLS", defaultGeneralToolCallLimit, 1, 10000)
}

func limitedAgentToolLimit() int {
	return envIntRange("ARTEX_MAX_LIMITED_AGENT_TOOL_CALLS", defaultLimitedToolCallLimit, 1, 10000)
}

// plannerAgentToolLimit is the per-round tool-call cap for the planner.
func plannerAgentToolLimit() int {
	return envIntRange("ARTEX_MAX_PLANNER_TOOL_CALLS", defaultPlannerToolCallLimit, 1, 10000)
}

type toolCallLimitKey struct{}

// WithToolCallLimit overrides the per-run tool-call hard cap.
func WithToolCallLimit(ctx context.Context, limit int) context.Context {
	if limit <= 0 {
		limit = generalAgentToolLimit()
	}
	return context.WithValue(ctx, toolCallLimitKey{}, limit)
}

func toolCallLimitFromContext(ctx context.Context) int {
	if v, ok := ctx.Value(toolCallLimitKey{}).(int); ok && v > 0 {
		return v
	}
	return generalAgentToolLimit()
}

// isMalformedToolFailure recognizes model/tool errors that are about the tool
// call itself (unknown tool, invalid arguments), not target or network failure.
func isMalformedToolFailure(out string, isError bool) bool {
	if !isError {
		return false
	}
	s := strings.ToLower(out)
	for _, marker := range []string{
		"invalid tool input", "unknown tool", "missing required property",
		"invalid arguments", "unexpected name", "tool not found", "invalid tool",
	} {
		if strings.Contains(s, marker) {
			return true
		}
	}
	return false
}

const adviserSystemPrompt = `You are a silent penetration-test mentor reviewing one running worker's tool history. Give 2-4 brief, concrete suggestions to unstick it: change approach, try another endpoint/parameter/asset inside the authorized scope, verify an assumption, or stop and write back what is already known. Never authorize targets or actions outside the given scope. Never invent evidence. Reply in plain text, no markdown fences, at most 180 words.`

func adviserPrompt(trigger, tool string, count int, history string) string {
	var b strings.Builder
	b.WriteString("Trigger: ")
	b.WriteString(trigger)
	if tool != "" {
		b.WriteString("\nCurrent/recent tool: ")
		b.WriteString(tool)
	}
	if count > 0 {
		b.WriteString("\nRepeated call count: ")
		b.WriteString(strconv.Itoa(count))
	}
	b.WriteString("\nRecent tool history:\n")
	b.WriteString(history)
	b.WriteString("\nGive concise corrective guidance for the next step.")
	return b.String()
}

func callAdviser(ctx context.Context, cfg AdviserConfig, trigger, tool string, count int, history string) string {
	if cfg.Provider == nil {
		return ""
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = adviserDefaultTimeout
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req := llm.CompletionRequest{
		System:    []string{adviserSystemPrompt},
		Messages:  []llm.Message{llm.UserText(adviserPrompt(trigger, tool, count, history))},
		MaxTokens: 320,
		Thinking:  "disabled",
	}
	msg, _, _, err := cfg.Provider.Complete(cctx, req)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(msg.Text())
}
