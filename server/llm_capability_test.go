package server

import (
	"context"
	"iter"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

type capabilityFakeProvider struct {
	failTool bool
}

func (p *capabilityFakeProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) {}
}

func (p *capabilityFakeProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	sys := ""
	if len(req.System) > 0 {
		sys = req.System[0]
	}
	switch {
	case len(req.Tools) > 0:
		if p.failTool {
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("cannot call tools")}}, "stop", llm.Usage{}, nil
		}
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "t1", Name: "echo", Input: []byte(`{"value":"ping"}`)}}}, "tool", llm.Usage{}, nil
	case sys == "Reply with exactly OK and nothing else.":
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("OK")}}, "stop", llm.Usage{}, nil
	default:
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(`{"ok":true}`)}}, "stop", llm.Usage{}, nil
	}
}

func TestRunLLMCapabilityTests(t *testing.T) {
	res := runLLMCapabilityTests(context.Background(), &capabilityFakeProvider{})
	if len(res) != 3 {
		t.Fatalf("results = %d, want 3", len(res))
	}
	for _, r := range res {
		if !r.OK {
			t.Errorf("%s failed: %s", r.Name, r.Detail)
		}
	}
	res = runLLMCapabilityTests(context.Background(), &capabilityFakeProvider{failTool: true})
	found := false
	for _, r := range res {
		if r.Name == "tool_call" {
			found = true
			if r.OK {
				t.Fatal("tool_call should fail when provider returns no tool call")
			}
		}
	}
	if !found {
		t.Fatal("tool_call test missing")
	}
}
