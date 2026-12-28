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

// Proxy/tunnel failures are infrastructure errors, not WAF responses: the
// request never reached the target, so the worker must escalate instead of
// attempting Cloudflare clearance.
func TestIsEgressInfrastructureError(t *testing.T) {
	for _, msg := range []string{
		"Failed to perform, curl: (56) CONNECT tunnel failed, response 502",
		"CONNECT tunnel failed, response 407",
		"upstream proxy authentication failed (407); update credentials",
		"all upstream proxies failed after 6 attempts: proxy CONNECT refused: HTTP/1.1 502 Bad Gateway",
		"upstream proxy pool paused for 2m0s",
	} {
		if !isEgressInfrastructureError(msg) {
			t.Errorf("should classify as egress infrastructure error: %q", msg)
		}
	}
	for _, msg := range []string{"", "timeout", "HTTP/1.1 403 Forbidden", "curl: (6) Could not resolve host: target"} {
		if isEgressInfrastructureError(msg) {
			t.Errorf("should not classify as egress infrastructure error: %q", msg)
		}
	}
}
