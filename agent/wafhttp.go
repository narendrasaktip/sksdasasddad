package agent

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/wire"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// WafHTTP is the WAF-aware companion to RawHTTP: it runs curl_cffi inside the
// task sandbox with a real browser TLS/HTTP2 fingerprint (impersonate) so a
// Cloudflare/Akamai-style edge that blocks Go's default ClientHello or plain
// curl headers still accepts the request, while the exchange is captured into
// the task traffic store through the WireRecorder (client-side capture, since
// a MITM recording proxy would rewrite the TLS fingerprint). Cookie/clearance
// headers can be passed in and Set-Cookie values are returned for reuse.
const wafHTTPMaxBody = 64 << 10

type wafHTTPInput struct {
	Method          string            `json:"method"`
	URL             string            `json:"url"`
	Headers         []wire.Header     `json:"headers"`
	Body            string            `json:"body"`
	Impersonate     string            `json:"impersonate"`
	Cookies         map[string]string `json:"cookies"`
	ResetCookies    bool              `json:"reset_cookies"`
	FollowRedirects bool              `json:"follow_redirects"`
	TimeoutMS       int               `json:"timeout_ms"`
}

type wafHTTPOutput struct {
	Status        int           `json:"status"`
	StatusLine    string        `json:"status_line,omitempty"`
	Headers       []wire.Header `json:"headers,omitempty"`
	Body          string        `json:"body,omitempty"`
	SetCookies    []string      `json:"set_cookies,omitempty"`
	DurationMS    int64         `json:"duration_ms"`
	Truncated     bool          `json:"truncated,omitempty"`
	ExchangeID    string        `json:"exchange_id,omitempty"`
	Impersonate   string        `json:"impersonate"`
	CookiesReused int           `json:"cookies_reused,omitempty"`
	CookiesSaved  int           `json:"cookies_saved,omitempty"`
	WAFDetected   bool          `json:"waf_detected,omitempty"`
	WAFVendor     string        `json:"waf_vendor,omitempty"`
	WAFKind       string        `json:"waf_kind,omitempty"`
	WAFHint       string        `json:"waf_hint,omitempty"`
	WAFBlocked    bool          `json:"waf_blocked,omitempty"`
	WAFBlockCount int           `json:"waf_block_count,omitempty"`
	EgressFailed  bool          `json:"egress_unavailable,omitempty"`
	Error         string        `json:"error,omitempty"`
}

// isEgressInfrastructureError recognizes failures of the sandbox egress proxy
// tunnel itself (upstream proxy auth/outage, CONNECT 502/407). The request never
// reached the target, so retrying payloads, WAF hints, or Cloudflare clearance
// cannot fix it.
func isEgressInfrastructureError(msg string) bool {
	lower := strings.ToLower(msg)
	if strings.Contains(lower, "upstream proxy") || strings.Contains(lower, "proxy authentication failed") ||
		strings.Contains(lower, "proxy connect refused") || strings.Contains(lower, "proxy pool") {
		return true
	}
	return strings.Contains(lower, "connect tunnel failed") &&
		(strings.Contains(lower, "response 502") || strings.Contains(lower, "response 407") ||
			strings.Contains(lower, "response 503") || strings.Contains(lower, "response 504"))
}

var wafImpersonateRe = regexp.MustCompile(`^[a-z0-9_]{1,40}$`)

func wafHTTPInputSchema() map[string]any {
	hdr := rawHTTPInputSchema()["properties"].(map[string]any)["headers"]
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"method":  map[string]any{"type": "string", "description": "HTTP method (default GET)"},
			"url":     map[string]any{"type": "string", "description": "absolute http:// or https:// URL"},
			"headers": hdr,
			"body":    map[string]any{"type": "string", "description": "raw request body text"},
			"impersonate": map[string]any{
				"type":        "string",
				"description": "curl_cffi browser TLS/HTTP2 profile, e.g. chrome, chrome124, safari17_2_ios. Default chrome.",
			},
			"cookies": map[string]any{
				"type":                 "object",
				"description":          "cookies to send (e.g. harvested cf_clearance/session); merged into a Cookie header and overrides saved cookies for this host",
				"additionalProperties": map[string]any{"type": "string"},
			},
			"reset_cookies":    map[string]any{"type": "boolean", "description": "clear the saved cookie/clearance jar for this task+host before sending (default false)"},
			"follow_redirects": map[string]any{"type": "boolean", "description": "follow redirects inside one exchange (default false, keeps the 3xx byte-visible)"},
			"timeout_ms":       map[string]any{"type": "integer", "description": "timeout in milliseconds (default 15000)"},
		},
		"required": []any{"url"},
	}
}

// wafHTTPPython is executed inside the sandbox worker container (which ships
// curl_cffi). It reads the request JSON path from argv[1] and prints one JSON
// result object on stdout.
const wafHTTPPython = `import base64, json, sys, time
try:
    from curl_cffi import requests as creq
except Exception as exc:
    print(json.dumps({"error": "curl_cffi unavailable: %s" % exc}))
    sys.exit(0)
try:
    req = json.load(open(sys.argv[1], "r", encoding="utf-8"))
    headers = {str(k): str(v) for k, v in (req.get("headers") or {}).items()}
    cookies = req.get("cookies") or {}
    if cookies:
        jar = "; ".join("%s=%s" % (k, v) for k, v in cookies.items())
        if headers.get("Cookie"):
            headers["Cookie"] = headers["Cookie"] + "; " + jar
        else:
            headers["Cookie"] = jar
    kwargs = {"headers": headers, "timeout": (req.get("timeout_ms") or 15000) / 1000.0,
              "allow_redirects": bool(req.get("follow_redirects"))}
    if req.get("body") is not None and req.get("body") != "":
        kwargs["data"] = req["body"].encode("utf-8", "replace")
    imp = req.get("impersonate") or "chrome"
    kwargs["impersonate"] = imp
    t0 = time.time()
    resp = creq.request(req.get("method") or "GET", req["url"], **kwargs)
    dur = int((time.time() - t0) * 1000)
    hdrs = []
    for k, v in resp.headers.multi_items():
        hdrs.append({"name": k, "value": v})
    raw = resp.content or b""
    trunc = len(raw) > 65536
    try:
        text = raw[:65536].decode("utf-8", "replace")
    except Exception:
        text = ""
    out = {"status": resp.status_code, "status_line": "HTTP/1.1 %d" % resp.status_code,
           "headers": hdrs, "body": text, "truncated": trunc, "duration_ms": dur,
           "impersonate": imp}
    try:
        sc = resp.headers.get_list("set-cookie")
    except Exception:
        sc = []
    if sc:
        out["set_cookies"] = [str(x) for x in sc]
    print(json.dumps(out))
except Exception as exc:
    print(json.dumps({"error": str(exc)}))
`

func (t *ToolSet) wafHTTPTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "WafHTTP",
		Description: "WAF-aware HTTP request using curl_cffi browser TLS/HTTP2 impersonation inside the task sandbox, " +
			"with the exchange recorded into task traffic so findings stay provable. Use this instead of RawHTTP/WebFetch/curl " +
			"when a host returns 403/challenge pages from a WAF/CDN (Cloudflare/Akamai/etc) or when the request fingerprint is " +
			"the block: it emits a real browser ClientHello while recording the request/response client-side (a MITM proxy " +
			"would alter the fingerprint). Accepts cookies (e.g. harvested cf_clearance) and returns Set-Cookie headers for " +
			"reuse from the same egress/UA. Validates target scope and records exchange_id like RawHTTP.",
		Schema:   wafHTTPInputSchema(),
		ReadOnly: func(json.RawMessage) bool { return false },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var in wafHTTPInput
			if err := json.Unmarshal(input, &in); err != nil {
				return actool.Errorf("invalid WafHTTP input: " + err.Error()), nil
			}
			imp := strings.ToLower(strings.TrimSpace(in.Impersonate))
			if imp == "" {
				imp = "chrome"
			}
			if !wafImpersonateRe.MatchString(imp) {
				return actool.Errorf(fmt.Sprintf("invalid impersonate profile %q (letters/digits/underscore only)", in.Impersonate)), nil
			}
			timeoutMS := in.TimeoutMS
			if timeoutMS <= 0 {
				timeoutMS = 15000
			}
			if timeoutMS > 120000 {
				timeoutMS = 120000
			}
			wireReq := wire.RawHTTPRequest{
				Method: in.Method, URL: in.URL, Headers: in.Headers, Body: []byte(in.Body), TimeoutMS: timeoutMS,
			}
			if err := validateWireRequests(ctx, "WafHTTP", []wire.RawHTTPRequest{wireReq}); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if WireRecorderFrom(ctx) == nil {
				return actool.Errorf("WafHTTP requires task traffic recording"), nil
			}
			if err := intercept.CheckStatefulTool(ctx, "WafHTTP", input, "", ""); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			reqHead, reqBody, _, err := wireReq.BuildRequest()
			if err != nil {
				return actool.Errorf("build request: " + err.Error()), nil
			}
			// Build the header map for curl_cffi from the ordered wire headers.
			hdrMap := map[string]string{}
			for _, h := range in.Headers {
				if strings.TrimSpace(h.Name) == "" {
					continue
				}
				if prev, ok := hdrMap[h.Name]; ok {
					hdrMap[h.Name] = prev + ", " + h.Value
				} else {
					hdrMap[h.Name] = h.Value
				}
			}
			info, _ := SandboxRunInfoFromContext(ctx)
			host := ""
			if u, uerr := url.Parse(in.URL); uerr == nil {
				host = u.Hostname()
			}
			// Reuse the exact UA that earned the exported clearance when the caller
			// did not supply one explicitly.
			if host != "" {
				if ua := LoadWafUA(info.TaskID, host, info.TaskDir); ua != "" {
					hasUA := false
					for k := range hdrMap {
						if strings.EqualFold(k, "user-agent") {
							hasUA = true
							break
						}
					}
					if !hasUA {
						hdrMap["User-Agent"] = ua
					}
				}
			}
			payload := map[string]any{
				"method": in.Method, "url": in.URL, "headers": hdrMap, "body": string(reqBody),
				"impersonate": imp, "cookies": func() map[string]string {
					// Merge the saved clearance jar for this task+host with explicit cookies;
					// explicit values win. Reused automatically across workers/requests.
					merged := map[string]string{}
					if host != "" {
						if in.ResetCookies {
							wafJar.Clear(info.TaskID, host, info.TaskDir)
						} else {
							for k, v := range wafJar.Load(info.TaskID, host, info.TaskDir) {
								merged[k] = v
							}
						}
						for k, v := range in.Cookies {
							merged[k] = v
						}
					}
					// expose the reused count without leaking values
					return merged
				}(),
				"follow_redirects": in.FollowRedirects, "timeout_ms": timeoutMS,
			}
			pyJSON, _ := json.Marshal(payload)
			scriptB64 := base64.StdEncoding.EncodeToString([]byte(wafHTTPPython))
			reqB64 := base64.StdEncoding.EncodeToString(pyJSON)
			reqPath := fmt.Sprintf("/tmp/artex-waf-%d.json", time.Now().UnixNano())
			cmd := fmt.Sprintf("printf '%%s' '%s' | base64 -d > %s && printf '%%s' '%s' | base64 -d | python3 - %s; rm -f %s",
				reqB64, reqPath, scriptB64, reqPath, reqPath)
			rawOut, runErr := runWafHTTPCommand(ctx, cmd, timeoutMS+10000)
			out := wafHTTPOutput{Impersonate: imp}
			if runErr != nil {
				out.Error = runErr.Error()
			}
			if jerr := json.Unmarshal([]byte(strings.TrimSpace(rawOut)), &out); jerr != nil {
				if out.Error == "" {
					out.Error = "WafHTTP helper returned non-JSON: " + truncOutput(rawOut, 300)
				}
			}
			if out.Impersonate == "" {
				out.Impersonate = imp
			}
			if isEgressInfrastructureError(out.Error) {
				out.EgressFailed = true
				out.Error = "sandbox egress unavailable (request never reached the target): " + out.Error +
					" — do not retry, do not attempt WAF/Cloudflare clearance or browser; call ask_operator once with this error so the operator can fix the global proxy/egress"
			}
			if u, uerr := url.Parse(in.URL); uerr == nil && u.Hostname() != "" {
				info, _ := SandboxRunInfoFromContext(ctx)
				out.CookiesSaved = wafJar.Merge(info.TaskID, u.Hostname(), info.TaskDir, out.SetCookies)
				out.CookiesReused = len(wafJar.Load(info.TaskID, u.Hostname(), info.TaskDir))
			}
			if out.Status > 0 {
				if det := detectWAFResponse(out.Status, out.Headers, out.Body); det.Detected {
					out.WAFDetected, out.WAFVendor, out.WAFKind, out.WAFHint = true, det.Vendor, det.Kind, det.Hint
					count, blocked := noteWAFBlock(ctx, t, in.URL, det)
					out.WAFBlockCount = count
					out.WAFBlocked = blocked
				}
			}
			// Construct raw response heads for the traffic store (wire framing).
			var respHead bytes.Buffer
			fmt.Fprintf(&respHead, "%s\r\n", out.StatusLine)
			for _, h := range out.Headers {
				fmt.Fprintf(&respHead, "%s: %s\r\n", h.Name, h.Value)
			}
			respHead.WriteString("\r\n")
			wireRes := wire.RawHTTPResult{
				StatusLine: out.StatusLine, StatusCode: out.Status,
				Headers: out.Headers, Body: []byte(out.Body),
				RequestHead: reqHead, RequestBody: reqBody,
				ResponseHead: respHead.Bytes(), ResponseBody: []byte(out.Body),
				DurationMS: out.DurationMS, Truncated: out.Truncated, Error: out.Error,
			}
			exchangeID, rerr := recordWireExchange(ctx, wireReq, wireRes, out.Error)
			if rerr != nil {
				out.ExchangeID = ""
				jsonOut, _ := json.Marshal(struct {
					wafHTTPOutput
					RecordingError string `json:"recording_error,omitempty"`
				}{out, rerr.Error()})
				if out.Error != "" {
					return actool.Errorf(string(jsonOut)), nil
				}
				return actool.Text(string(jsonOut)), nil
			}
			out.ExchangeID = exchangeID
			jsonOut, _ := json.Marshal(out)
			if out.Error != "" || out.Status == 0 {
				return actool.Errorf(string(jsonOut)), nil
			}
			return actool.Text(string(jsonOut)), nil
		},
	})
}

// runWafHTTPCommand runs the helper inside the task sandbox (production) or
// locally when no sandbox is configured (same trust level as the Bash tool).
func runWafHTTPCommand(ctx context.Context, cmd string, timeoutMS int) (string, error) {
	if SandboxRequired() {
		resp, err := ExecInSandbox(ctx, []string{"bash", "-c", cmd}, "", timeoutMS, nil)
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				return "", errors.New("WafHTTP timed out")
			}
			return "", err
		}
		if resp.TimedOut {
			return "", errors.New("WafHTTP timed out")
		}
		if resp.Stderr != "" && strings.TrimSpace(resp.Stdout) == "" {
			return "", errors.New(strings.TrimSpace(resp.Stderr))
		}
		return resp.Stdout, nil
	}
	tctx, cancel := context.WithTimeout(ctx, time.Duration(timeoutMS)*time.Millisecond)
	defer cancel()
	c := exec.CommandContext(tctx, "bash", "-c", cmd)
	var out, errBuf bytes.Buffer
	c.Stdout, c.Stderr = &out, &errBuf
	err := c.Run()
	if tctx.Err() == context.DeadlineExceeded {
		return "", errors.New("WafHTTP timed out")
	}
	if err != nil && strings.TrimSpace(out.String()) == "" {
		return "", fmt.Errorf("%v: %s", err, strings.TrimSpace(errBuf.String()))
	}
	return out.String(), nil
}
