package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

// withWebSearch returns tools plus the web_search tool of an agent session, when
// the backend is enabled. The tool is built here rather than through
// agentcore.Options.EnableWebSearch so the call can be wrapped: the ddgs backend
// answers a rate-limited address with HTTP 202/429 and norma surfaces that as a
// plain error with no retry, so one busy minute kills every search of the run.
// The wrapper retries a bounded number of times with a backoff, and only for the
// answers a later attempt can fix — a bad query or an unknown backend fails on
// the first try. tools is not modified.
//
// When a proxy is configured, a direct twin is built too and the wrapper falls
// back to it: a proxy that is down, rejects auth, or is itself rate-limited by
// the backend must not be the only path to the search endpoint. The direct twin
// is skipped for deepseek, whose search runs on DeepSeek's servers and never
// touches the local proxy.
func withWebSearch(tools []actool.CoreTool, o WebSearchOpts) []actool.CoreTool {
	if !o.Enabled {
		return tools
	}
	if b := strings.ToLower(strings.TrimSpace(o.Backend)); b == "searxng" || b == "sploitus" {
		if t, err := newExtraSearchTool(o); err == nil {
			return append(append([]actool.CoreTool{}, tools...), t)
		}
		return tools
	}
	build := func(proxy string) (actool.CoreTool, error) {
		return actool.NewWebSearch(actool.WebSearchConfig{
			Backend: o.Backend, BraveAPIKey: o.BraveKey, TavilyAPIKey: o.TavilyKey,
			KeenableAPIKey: o.KeenableKey, KeenableTitle: KeenableSearchTitle,
			DeepSeekBaseURL: o.DeepSeekBaseURL, DeepSeekAPIKey: o.DeepSeekAPIKey,
			DeepSeekModel: o.DeepSeekModel, Proxy: proxy,
		})
	}
	ws, err := build(o.Proxy)
	if err != nil {
		return tools // misconfigured backend: the run stays usable without the tool
	}
	var alt actool.CoreTool
	if o.Proxy != "" && o.Backend != "deepseek" {
		if d, err := build(""); err == nil {
			alt = d
		}
	}
	return append(tools[:len(tools):len(tools)], retryingSearch{CoreTool: ws, alt: alt, gate: searchGateFor(o)})
}

// searchRetryDelays is the backoff between attempts; len+1 is the attempt cap.
var searchRetryDelays = []time.Duration{2 * time.Second, 5 * time.Second}

const searchRateLimitCooldown = 10 * time.Second

// searchGate serializes calls to one backend across every task/worker in the
// process and enforces a minimum gap between requests. Parallel intents used to
// hammer the shared keyless endpoint until it returned 429 for everyone.
type searchGate struct {
	sem         chan struct{}
	mu          sync.Mutex
	nextAllowed time.Time
	minInterval time.Duration
}

func newSearchGate(minInterval time.Duration) *searchGate {
	return &searchGate{sem: make(chan struct{}, 1), minInterval: minInterval}
}

func (g *searchGate) acquire(ctx context.Context) (func(), error) {
	select {
	case g.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	for {
		g.mu.Lock()
		now := time.Now()
		start := g.nextAllowed
		if start.Before(now) {
			start = now
		}
		g.nextAllowed = start.Add(g.minInterval)
		g.mu.Unlock()
		wait := time.Until(start)
		if wait <= 0 {
			return func() { <-g.sem }, nil
		}
		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
			return func() { <-g.sem }, nil
		case <-ctx.Done():
			timer.Stop()
			<-g.sem
			return nil, ctx.Err()
		}
	}
}

func (g *searchGate) penalize(d time.Duration) {
	if g == nil || d <= 0 {
		return
	}
	g.mu.Lock()
	t := time.Now().Add(d)
	if t.After(g.nextAllowed) {
		g.nextAllowed = t
	}
	g.mu.Unlock()
}

var searchGates sync.Map // backend/key-class -> *searchGate

func searchGateFor(o WebSearchOpts) *searchGate {
	key := strings.TrimSpace(o.Backend) + "|keyless"
	switch o.Backend {
	case "brave-free":
		if strings.TrimSpace(o.BraveKey) != "" {
			key = o.Backend + "|keyed"
		}
	case "tavily":
		if strings.TrimSpace(o.TavilyKey) != "" {
			key = o.Backend + "|keyed"
		}
	case "keenable":
		if strings.TrimSpace(o.KeenableKey) != "" {
			key = o.Backend + "|keyed"
		}
	}
	if v, ok := searchGates.Load(key); ok {
		return v.(*searchGate)
	}
	interval := 2 * time.Second
	if strings.HasSuffix(key, "|keyed") {
		interval = 500 * time.Millisecond
	}
	actual, _ := searchGates.LoadOrStore(key, newSearchGate(interval))
	return actual.(*searchGate)
}

// retryingSearch retries the primary tool, and switches to alt (the direct twin)
// once the primary has failed for a reason the transport can explain.
type retryingSearch struct {
	actool.CoreTool
	alt  actool.CoreTool
	gate *searchGate
}

func (r retryingSearch) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	call := func() (actool.Result, error) {
		release := func() {}
		if r.gate != nil {
			var err error
			release, err = r.gate.acquire(ctx)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("web search cancelled while waiting for rate limit: %v", err)), nil
			}
		}
		defer release()
		return r.CoreTool.Call(ctx, in, tc)
	}
	res, err := call()
	for attempt, d := range searchRetryDelays {
		if !searchRetryable(ctx, res, err) {
			return res, err
		}
		if searchRateLimited(res, err) && r.gate != nil {
			r.gate.penalize(searchRateLimitCooldown * time.Duration(attempt+1))
		}
		select {
		case <-ctx.Done():
			return res, err
		case <-time.After(d):
		}
		if r.alt != nil {
			// One attempt on the other path, then keep whichever is in hand.
			r.CoreTool, r.alt = r.alt, nil
		}
		res, err = call()
	}
	return res, err
}

func searchErrorText(res actool.Result, err error) string {
	if err != nil {
		return err.Error()
	}
	if res.IsError {
		return res.Flatten()
	}
	return ""
}

func searchRateLimited(res actool.Result, err error) bool {
	s := strings.ToLower(searchErrorText(res, err))
	return strings.Contains(s, "rate-limiting") || strings.Contains(s, "too many requests") ||
		strings.Contains(s, "http 429") || strings.Contains(s, "status 429")
}

// searchRetryable reports whether the call failed for a reason a later attempt
// can fix: the backend refused the address (202/429), the request ran out of
// time while the run's own context is still alive, or the proxy itself could not
// be reached (a scheme-less proxy value dials ":0" and dies in milliseconds).
func searchRetryable(ctx context.Context, res actool.Result, err error) bool {
	if ctx.Err() != nil {
		return false
	}
	if err != nil {
		return true
	}
	if !res.IsError {
		return false
	}
	s := strings.ToLower(res.Flatten())
	return searchRateLimited(res, err) || strings.Contains(s, "context deadline exceeded") ||
		strings.Contains(s, "proxyconnect")
}
