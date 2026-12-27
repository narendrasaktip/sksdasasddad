package agent

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/wire"
)

func TestDetectWAFResponse(t *testing.T) {
	cf := detectWAFResponse(403, []wire.Header{{Name: "CF-Ray", Value: "abc"}}, "Just a moment...")
	if !cf.Detected || cf.Vendor != "cloudflare" {
		t.Fatalf("cloudflare challenge not detected: %+v", cf)
	}
	if strings.Contains(cf.Hint, "cf_clearance") {
		t.Fatalf("hint must not hardcode a cookie name: %s", cf.Hint)
	}
	generic := detectWAFResponse(403, nil, "<h1>403 Forbidden</h1> access denied")
	if !generic.Detected || generic.Vendor != "generic-waf" {
		t.Fatalf("generic block not detected: %+v", generic)
	}
	if got := detectWAFResponse(200, nil, "normal app page"); got.Detected {
		t.Fatalf("200 normal page flagged: %+v", got)
	}
}
