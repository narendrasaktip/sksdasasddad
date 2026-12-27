package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestWafHTTPToolMetadataAndValidation(t *testing.T) {
	tool := NewToolSet(nil, "worker").wafHTTPTool()
	if tool.Name() != "WafHTTP" {
		t.Fatalf("tool name=%q", tool.Name())
	}
	props, _ := tool.InputSchema()["properties"].(map[string]any)
	for _, key := range []string{"url", "impersonate", "cookies", "headers", "follow_redirects"} {
		if _, ok := props[key]; !ok {
			t.Errorf("schema missing property %q", key)
		}
	}
	if !strings.Contains(tool.Description(), "curl_cffi") || !strings.Contains(tool.Description(), "recorded") {
		t.Fatalf("description should mention curl_cffi and recording: %q", tool.Description())
	}
	res, err := tool.Call(context.Background(), json.RawMessage(`{"url":"https://example.com/","impersonate":"bad/name"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "impersonate") {
		t.Fatalf("bad impersonate must be rejected: err=%v %q", res.IsError, res.Flatten())
	}
}
