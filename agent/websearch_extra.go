package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

type ExtraSearchResult struct {
	Title       string `json:"title"`
	URL         string `json:"url"`
	Description string `json:"description,omitempty"`
	Source      string `json:"source,omitempty"`
	Type        string `json:"type,omitempty"`
	ID          string `json:"id,omitempty"`
	Date        string `json:"date,omitempty"`
}

func extraSearchClient(proxy string) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if p := strings.TrimSpace(proxy); p != "" {
		if u, err := url.Parse(p); err == nil && u.Host != "" {
			tr.Proxy = http.ProxyURL(u)
		}
	}
	return &http.Client{Timeout: 30 * time.Second, Transport: tr}
}

func searchSearXNG(ctx context.Context, base, proxy, query string, limit int) ([]ExtraSearchResult, error) {
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	if base == "" {
		return nil, fmt.Errorf("searxng backend requires ARTEX_SEARXNG_URL")
	}
	u := base + "/search?" + url.Values{"q": {query}, "format": {"json"}, "safesearch": {"0"}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; ARTEX web_search)")
	resp, err := extraSearchClient(proxy).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("searxng returned HTTP %d: %s", resp.StatusCode, firstLine(string(raw), 160))
	}
	var parsed struct {
		Results []struct {
			Title   string `json:"title"`
			URL     string `json:"url"`
			Content string `json:"content"`
		} `json:"results"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("searxng returned invalid JSON: %w", err)
	}
	out := make([]ExtraSearchResult, 0, limit)
	for _, r := range parsed.Results {
		if len(out) >= limit {
			break
		}
		out = append(out, ExtraSearchResult{Title: r.Title, URL: r.URL, Description: r.Content, Source: "searxng"})
	}
	return out, nil
}

func searchSploitus(ctx context.Context, base, proxy, query string, limit int) ([]ExtraSearchResult, error) {
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	if base == "" {
		base = "https://sploitus.com"
	}
	body, _ := json.Marshal(map[string]any{"query": query, "type": "exploits", "sort": "default", "title": false})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/search", strings.NewReader(string(body)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Origin", base)
	req.Header.Set("Referer", base+"/")
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/124 Safari/537.36")
	resp, err := extraSearchClient(proxy).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("sploitus returned HTTP %d: %s", resp.StatusCode, firstLine(string(raw), 160))
	}
	var parsed struct {
		Exploits []struct {
			Title  string `json:"title"`
			Type   string `json:"type"`
			ID     string `json:"id"`
			CVE    string `json:"cve"`
			Source string `json:"source"`
			Date   string `json:"date"`
		} `json:"exploits"`
		Tools []struct {
			Title  string `json:"title"`
			Type   string `json:"type"`
			ID     string `json:"id"`
			Source string `json:"source"`
			Date   string `json:"date"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("sploitus returned invalid JSON: %w", err)
	}
	out := make([]ExtraSearchResult, 0, limit)
	for _, e := range parsed.Exploits {
		if len(out) >= limit {
			break
		}
		out = append(out, ExtraSearchResult{Title: e.Title, URL: base + "/exploit/" + url.PathEscape(e.ID), Source: "sploitus", Type: e.Type, ID: e.ID, Date: e.Date})
	}
	for _, t := range parsed.Tools {
		if len(out) >= limit {
			break
		}
		out = append(out, ExtraSearchResult{Title: t.Title, URL: base + "/tool/" + url.PathEscape(t.ID), Source: "sploitus", Type: t.Type, ID: t.ID, Date: t.Date})
	}
	return out, nil
}

// SearchExtraWeb exposes the extra search providers for the settings test endpoint.
func SearchExtraWeb(ctx context.Context, backend, proxy, query string, limit int) ([]ExtraSearchResult, error) {
	switch strings.ToLower(strings.TrimSpace(backend)) {
	case "searxng":
		return searchSearXNG(ctx, os.Getenv("ARTEX_SEARXNG_URL"), proxy, query, limit)
	case "sploitus":
		return searchSploitus(ctx, os.Getenv("ARTEX_SPLOITUS_URL"), proxy, query, limit)
	}
	return nil, fmt.Errorf("unknown extra search backend %q", backend)
}

func newExtraSearchTool(o WebSearchOpts) (actool.CoreTool, error) {
	backend := strings.ToLower(strings.TrimSpace(o.Backend))
	run := func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
		var in struct {
			Query string `json:"query"`
			Limit int    `json:"limit"`
		}
		if err := json.Unmarshal(input, &in); err != nil {
			return actool.Errorf("Error: invalid input: " + err.Error()), nil
		}
		q := strings.TrimSpace(in.Query)
		if q == "" {
			return actool.Errorf("Error: query must not be empty"), nil
		}
		limit := in.Limit
		if limit <= 0 {
			limit = 5
		}
		if limit > 20 {
			limit = 20
		}
		var results []ExtraSearchResult
		var err error
		switch backend {
		case "searxng":
			results, err = searchSearXNG(ctx, os.Getenv("ARTEX_SEARXNG_URL"), o.Proxy, q, limit)
		case "sploitus":
			results, err = searchSploitus(ctx, os.Getenv("ARTEX_SPLOITUS_URL"), o.Proxy, q, limit)
		default:
			return actool.Errorf("Error: unknown extra search backend " + backend), nil
		}
		if err != nil {
			return actool.Errorf("Error searching web via " + backend + ": " + err.Error()), nil
		}
		raw, _ := json.MarshalIndent(map[string]any{"backend": backend, "query": q, "results": results}, "", "  ")
		return actool.Text(truncateScopeUTF8Bytes(string(raw), 50000)), nil
	}
	return actool.Build(actool.Spec{
		Name:        "web_search",
		Description: "Search the web and return ranked results (title, URL, description) — metadata only, up to 5 by default. Use WebFetch to read a result URL.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"query": map[string]any{"type": "string", "description": "The search query."},
				"limit": map[string]any{"type": "integer", "description": "Maximum results (1-20). Default 5.", "minimum": 1, "maximum": 20},
			},
			"required": []any{"query"},
		},
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(_ context.Context, input json.RawMessage, _ acperm.Context) acperm.Decision {
			var in struct {
				Query string `json:"query"`
			}
			_ = json.Unmarshal(input, &in)
			return acperm.AskUser("web search: " + in.Query)
		},
		Run: func(ctx context.Context, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, input)
		},
	}), nil
}
