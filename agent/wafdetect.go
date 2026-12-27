package agent

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/wire"
)

// WAFDetection is a lightweight response classifier: it tells the agent (in the
// tool result itself) that a request was blocked by an edge/WAF instead of the
// application, and which autonomous next step to take. It is advisory metadata
// so a worker can pivot immediately without spending turns discovering the
// block type by hand.
type WAFDetection struct {
	Detected bool
	Vendor   string
	Kind     string // challenge | block | rate_limit
	Hint     string
}

func headerValue(headers []wire.Header, name string) string {
	for _, h := range headers {
		if strings.EqualFold(h.Name, name) {
			return strings.TrimSpace(h.Value)
		}
	}
	return ""
}

// detectWAFResponse classifies a response by status, headers and body markers.
func detectWAFResponse(status int, headers []wire.Header, body string) WAFDetection {
	lower := strings.ToLower(body)
	vendor := ""
	switch {
	case headerValue(headers, "cf-ray") != "" || headerValue(headers, "cf-mitigated") != "" || strings.Contains(lower, "cloudflare"):
		vendor = "cloudflare"
	case headerValue(headers, "x-amzn-waf-action") != "" || strings.Contains(lower, "aws waf"):
		vendor = "aws-waf"
	case headerValue(headers, "x-sucuri-id") != "" || strings.Contains(lower, "sucuri"):
		vendor = "sucuri"
	case headerValue(headers, "x-akamai-transformed") != "" || strings.Contains(lower, "reference #18") || strings.Contains(lower, "akamai"):
		vendor = "akamai"
	case strings.Contains(lower, "incap_ses") || strings.Contains(lower, "visid_incap") || strings.Contains(lower, "imperva") || strings.Contains(lower, "incapsula"):
		vendor = "imperva"
	case headerValue(headers, "x-waf-event-info") != "" || strings.Contains(lower, "bjkre"+"atif waf") || strings.Contains(lower, "f5 big-ip") || strings.Contains(lower, "bigip"):
		vendor = "f5-or-appliance-waf"
	}
	challengeMarkers := []string{
		"just a moment", "cf-challenge", "challenge-platform", "cf_chl_opt", "enable javascript and cookies",
		"checking your browser", "verifying you are human", "captcha", "turnstile", "attention required",
	}
	isChallenge := false
	for _, m := range challengeMarkers {
		if strings.Contains(lower, m) {
			isChallenge = true
			break
		}
	}
	if vendor == "" && !isChallenge {
		switch status {
		case 403, 406, 429, 503:
			if strings.Contains(lower, "forbidden") || strings.Contains(lower, "access denied") || strings.Contains(lower, "blocked") || strings.Contains(lower, "rate limit") {
				vendor = "generic-waf"
			}
		}
	}
	if vendor == "" {
		return WAFDetection{}
	}
	kind := "block"
	switch {
	case isChallenge:
		kind = "challenge"
	case status == 429:
		kind = "rate_limit"
	}
	hint := fmt.Sprintf("WAF/CDN %s detected (%s, status %d). Do not repeat this payload through RawHTTP/WebFetch/curl. "+
		"Route this host through WafHTTP (curl_cffi browser TLS/HTTP2, cookies reused from the task jar) or headless Chromium "+
		"(harvest_clearance.js / browser_exec.js); for a JS/Turnstile challenge solve the clearance then replay from the same "+
		"sticky egress, and if the edge is the only layer behind the CDN try origin discovery. For an actual WAF rule block "+
		"(verdict=block), walk the waf-bypass mutation ladder (encoding, case, content-type, method, parameter pollution) and "+
		"verify the application response, not just a 200 challenge page.", vendor, kind, status)
	if vendor == "generic-waf" {
		hint = fmt.Sprintf("Possible WAF/edge block (status %d). Do not repeat the same payload; use WafHTTP/browser_exec, "+
			"fingerprint the block (cfprobe/wafw00f) and walk waf-bypass before reporting.", status)
	}
	return WAFDetection{Detected: true, Vendor: vendor, Kind: kind, Hint: hint}
}

// addWAFDetectionFields decorates a tool result map with waf_* advisory fields.
func addWAFDetectionFields(out map[string]any, status int, headers []wire.Header, body string) {
	det := detectWAFResponse(status, headers, body)
	if !det.Detected {
		return
	}
	out["waf_detected"] = true
	out["waf_vendor"] = det.Vendor
	out["waf_kind"] = det.Kind
	out["waf_hint"] = det.Hint
}

// WAF block governor: count repeated blocks per task+host and write ONE hint
// (so the planner sees the WAF constraint instead of dispatching more payloads
// at the edge), and mark the host as WAF-blocked in the tool result.
var (
	wafBlockMu    sync.Mutex
	wafBlockCount = map[string]int{}
	wafBlockNoted = map[string]bool{}
)

const wafBlockHintThreshold = 2

func noteWAFBlock(ctx context.Context, t *ToolSet, rawURL string, det WAFDetection) (count int, blocked bool) {
	if !det.Detected {
		return 0, false
	}
	host := ""
	if u, err := url.Parse(rawURL); err == nil {
		host = strings.ToLower(u.Hostname())
	}
	key := wireTaskID(ctx) + "|" + host
	wafBlockMu.Lock()
	wafBlockCount[key]++
	count = wafBlockCount[key]
	blocked = count >= wafBlockHintThreshold
	noted := wafBlockNoted[key]
	if blocked && !noted {
		wafBlockNoted[key] = true
	}
	wafBlockMu.Unlock()
	if blocked && !noted && t != nil && t.ts != nil {
		text := fmt.Sprintf("WAF/CDN block persists on %s (%s, kind=%s, %d blocked responses within this task). Stop sending the same payload through RawHTTP/WebFetch/curl: use WafHTTP (curl_cffi browser TLS/HTTP2, saved cookie jar) or headless Chromium (harvest_clearance.js / browser_exec.js), replay clearance from the same sticky egress, or try origin discovery before the waf-bypass mutation ladder.", host, det.Vendor, det.Kind, count)
		if _, err := t.addOneHint(hintItem{Text: text}); err == nil {
			if t.notifyHint != nil {
				t.notifyHint(t.worker, []string{text})
			} else if t.notify != nil {
				t.notify()
			}
		}
	}
	return count, blocked
}
