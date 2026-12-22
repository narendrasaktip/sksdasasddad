package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/norma/llm"
)

type llmCapabilityResult struct {
	Name      string `json:"name"`
	OK        bool   `json:"ok"`
	Detail    string `json:"detail,omitempty"`
	LatencyMS int64  `json:"latency_ms"`
}

// runLLMCapabilityTests exercises the abilities agents actually depend on:
// plain completion, JSON-only output and tool-calling. Each check is isolated
// and returns a clear pass/fail detail instead of failing the whole probe.
func runLLMCapabilityTests(ctx context.Context, prov llm.Provider) []llmCapabilityResult {
	if prov == nil {
		return nil
	}
	run := func(name string, fn func(context.Context) (ok bool, detail string)) llmCapabilityResult {
		start := time.Now()
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		ok, detail := fn(cctx)
		return llmCapabilityResult{Name: name, OK: ok, Detail: detail, LatencyMS: time.Since(start).Milliseconds()}
	}
	var out []llmCapabilityResult
	out = append(out, run("basic", func(c context.Context) (bool, string) {
		msg, _, _, err := prov.Complete(c, llm.CompletionRequest{
			System:    []string{"Reply with exactly OK and nothing else."},
			Messages:  []llm.Message{llm.UserText("ping")},
			MaxTokens: 16,
			Thinking:  "disabled",
		})
		if err != nil {
			return false, err.Error()
		}
		text := strings.TrimSpace(msg.Text())
		if text == "" {
			return false, "empty response"
		}
		return strings.Contains(strings.ToUpper(text), "OK"), "reply: " + oneLine(text)
	}))
	out = append(out, run("json", func(c context.Context) (bool, string) {
		msg, _, _, err := prov.Complete(c, llm.CompletionRequest{
			System:    []string{`Return only a JSON object with the key "ok" set to true. No prose, no code fence.`},
			Messages:  []llm.Message{llm.UserText("Return the JSON object now.")},
			MaxTokens: 64,
			Thinking:  "disabled",
		})
		if err != nil {
			return false, err.Error()
		}
		text := strings.TrimSpace(msg.Text())
		text = strings.TrimPrefix(strings.TrimSuffix(strings.TrimPrefix(text, "```json"), "```"), "```")
		var v struct {
			OK bool `json:"ok"`
		}
		if err := json.Unmarshal([]byte(strings.TrimSpace(text)), &v); err != nil {
			return false, "invalid JSON: " + oneLine(text)
		}
		return v.OK, "json ok=" + map[bool]string{true: "true", false: "false"}[v.OK]
	}))
	out = append(out, run("tool_call", func(c context.Context) (bool, string) {
		msg, _, _, err := prov.Complete(c, llm.CompletionRequest{
			System:   []string{"Use the provided tool when the user asks you to call it. Do not answer in plain text."},
			Messages: []llm.Message{llm.UserText(`Call the echo tool with value "ping".`)},
			Tools: []llm.ToolSchema{{
				Name:        "echo",
				Description: "Echo one value back.",
				InputSchema: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"value": map[string]any{"type": "string"},
					},
					"required": []any{"value"},
				},
			}},
			MaxTokens: 128,
			Thinking:  "disabled",
		})
		if err != nil {
			return false, err.Error()
		}
		uses := msg.ToolUses()
		for _, u := range uses {
			if u.Name == "echo" {
				return true, "tool call: echo " + string(u.Input)
			}
		}
		return false, "no echo tool call returned"
	}))
	return out
}

// llmProfileCapability runs the capability suite against one stored LLM profile.
func (s *Server) llmProfileCapability(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad profile id")
		return
	}
	p, err := s.m.pg.ProfileByID(id)
	if err != nil || p == nil {
		writeErr(w, 404, "profile not found")
		return
	}
	prov, cfg, ok := s.providerForProfile(id)
	if !ok {
		writeErr(w, 503, "profile provider unavailable")
		return
	}
	results := runLLMCapabilityTests(r.Context(), prov)
	writeJSON(w, 200, map[string]any{
		"profile_id": id,
		"profile":    p.Name,
		"format":     p.Format,
		"model":      cfg.Model,
		"results":    results,
	})
}

var _ = agent.Config{}
