package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestExtraSearchSearXNGAndSploitus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/search":
			if r.Method == http.MethodGet {
				_ = json.NewEncoder(w).Encode(map[string]any{"results": []map[string]any{
					{"title": "One", "url": "https://one.example", "content": "first result"},
					{"title": "Two", "url": "https://two.example", "content": "second result"},
				}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"exploits": []map[string]any{{"title": "CVE-X", "type": "cve", "id": "1", "source": "x", "date": "2026-01-01"}},
				"tools":    []map[string]any{{"title": "tool-x", "type": "tool", "id": "2", "source": "x"}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	t.Setenv("ARTEX_SEARXNG_URL", srv.URL)
	t.Setenv("ARTEX_SPLOITUS_URL", srv.URL)
	res, err := SearchExtraWeb(context.Background(), "searxng", "", "query", 5)
	if err != nil || len(res) != 2 || res[0].Source != "searxng" {
		t.Fatalf("searxng = %+v %v", res, err)
	}
	res, err = SearchExtraWeb(context.Background(), "sploitus", "", "query", 5)
	if err != nil || len(res) != 2 || res[0].Source != "sploitus" {
		t.Fatalf("sploitus = %+v %v", res, err)
	}
}
