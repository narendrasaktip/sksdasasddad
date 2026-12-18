package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/norma/skill"
	actool "github.com/Autumn-27/norma/tool"
)

// TestMeteredSkillEmptyNamePreValidation covers the pre-validation added to
// meteredSkill: an empty or missing "name" answers with the available-skill
// listing instead of the bare norma schema error (35 repeated failures over 72h
// in production logs).
func TestMeteredSkillEmptyNamePreValidation(t *testing.T) {
	reg := skill.NewRegistry(skill.Skill{Name: "sqli", Instructions: "x"}, skill.Skill{Name: "idor-bola", Instructions: "y"})
	t0 := actool.Build(actool.Spec{Name: "Skill", Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
		return actool.Text("should not reach the real tool on empty name"), nil
	}})
	wrapped := meterSkillTool(t0, nil, reg, "worker", agent.RunInfo{})

	res, err := wrapped.Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatalf("empty name must be a tool error result, not a Go error: %v", err)
	}
	out := res.Flatten()
	if !containsAll(t, out, `"name"`, "sqli", "idor-bola") {
		t.Fatalf("empty-name failure must name the available skills, got: %s", out)
	}

	// A valid name still passes through to the wrapped tool.
	res2, err := wrapped.Call(context.Background(), json.RawMessage(`{"name":"sqli"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := res2.Flatten(); got != "should not reach the real tool on empty name" {
		t.Fatalf("valid name must pass through to the real tool, got: %s", got)
	}
}

func containsAll(t *testing.T, s string, subs ...string) bool {
	t.Helper()
	for _, sub := range subs {
		if !strings.Contains(s, sub) {
			t.Fatalf("missing %q in %q", sub, s)
			return false
		}
	}
	return true
}
