package traffic

import (
	"context"
	"testing"
)

func TestResponseDriftSignals(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	ins := func(id, host, method, tmpl string, ts, status, respLen int, ctype string) {
		t.Helper()
		if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
			VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
			id, ts, host, method, tmpl, "https://"+host+tmpl, status, ctype, 10, respLen, tmpl); err != nil {
			t.Fatal(err)
		}
	}

	// Drift: status 200 -> 404, length shrank.
	ins("d1", "shop.example", "GET", "/invoice/1", 100, 200, 20000, "text/html")
	ins("d2", "shop.example", "GET", "/invoice/1", 200, 404, 120, "text/html")
	// Stable endpoint: two identical shapes -> no drift.
	ins("s1", "shop.example", "GET", "/api/health", 100, 200, 80, "application/json")
	ins("s2", "shop.example", "GET", "/api/health", 200, 200, 82, "application/json")
	// Single sample: no drift.
	ins("o1", "shop.example", "GET", "/api/once", 100, 200, 500, "application/json")

	got, err := tr.ResponseDriftSignals(context.Background(), "shop.example", false, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("drift signals = %d, want 1: %+v", len(got), got)
	}
	s := got[0]
	if s.Kind != "response_shape_changed" || s.Template != "/invoice/{id}" || s.Method != "GET" {
		t.Fatalf("unexpected signal: %+v", s)
	}
	if s.SampleID != "d2" {
		t.Fatalf("sample id = %q, want latest exchange d2", s.SampleID)
	}
	if s.Severity != "medium" {
		t.Fatalf("severity = %q, want medium", s.Severity)
	}
}
