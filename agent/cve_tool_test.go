package agent

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseCVEIDs(t *testing.T) {
	ids, err := parseCVEIDs("cve-2024-3400, CVE-2021-44228 cve-2024-3400")
	if err != nil || len(ids) != 2 || ids[0] != "CVE-2024-3400" || ids[1] != "CVE-2021-44228" {
		t.Fatalf("ids=%v err=%v", ids, err)
	}
	for _, bad := range []string{"", "CVE-24-1", "not-a-cve", "CVE-2024-1 CVE-2024-2 CVE-2024-3 CVE-2024-4 CVE-2024-5 CVE-2024-6"} {
		if _, err := parseCVEIDs(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestCVEIntelLookupMergesFeeds(t *testing.T) {
	t.Setenv("NVD_API_KEY", "test-key")
	kev := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"vulnerabilities":[{"cveID":"CVE-2024-3400","vendorProject":"Palo Alto","product":"PAN-OS","dateAdded":"2024-04-12","dueDate":"2024-04-19","knownRansomwareCampaignUse":"Unknown","requiredAction":"Apply mitigations"}]}`))
	}))
	defer kev.Close()
	epss := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":[{"cve":"CVE-2024-3400","epss":"0.97","percentile":"0.99","date":"2024-05-01"}]}`))
	}))
	defer epss.Close()
	nvd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("apiKey") != "test-key" {
			t.Errorf("NVD apiKey header = %q", r.Header.Get("apiKey"))
		}
		if r.URL.Query().Get("cveId") == "CVE-2024-3400" {
			_, _ = w.Write([]byte(`{"vulnerabilities":[{"cve":{"published":"2024-04-12T00:00:00","descriptions":[{"lang":"en","value":"Command injection in GlobalProtect"}],"metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":10.0,"baseSeverity":"CRITICAL","vectorString":"CVSS:3.1/AV:N"}}]},"references":[{"url":"https://example.test/advisory"}]}}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"vulnerabilities":[]}`))
	}))
	defer nvd.Close()

	c := newCVEIntel()
	c.kevURL, c.epssURL, c.nvdURL = kev.URL, epss.URL, nvd.URL

	out := c.lookup(t.Context(), []string{"CVE-2024-3400", "CVE-2024-9999"})
	b, _ := json.Marshal(out)
	got := string(b)
	for _, want := range []string{
		`"cve":"CVE-2024-3400"`, `"listed":true`, `"ransomware":"Unknown"`,
		`"score":0.97`, `"cvss":10`, `"severity":"CRITICAL"`, "Command injection", "example.test/advisory",
		`"cve":"CVE-2024-9999"`, `"found":false`, `"listed":false`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output missing %s: %s", want, got)
		}
	}

	// Second lookup is served from cache: same answer for a second id alone.
	if out2 := c.lookup(t.Context(), []string{"CVE-2024-3400"}); len(out2) != 1 || out2[0]["nvd"] == nil {
		t.Errorf("cached lookup = %v", out2)
	}
}

func TestCVEIntelDegradesWhenFeedFails(t *testing.T) {
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer bad.Close()
	c := newCVEIntel()
	c.kevURL, c.epssURL, c.nvdURL = bad.URL, bad.URL, bad.URL
	out := c.lookup(t.Context(), []string{"CVE-2024-3400"})
	if len(out) != 1 || out[0]["nvd_error"] == nil {
		t.Fatalf("expected nvd_error, got %v", out)
	}
	if _, ok := out[0]["kev"]; ok {
		t.Errorf("failed KEV feed should not claim listed=false: %v", out[0])
	}
}

func TestCVEIntelToolIsReadOnly(t *testing.T) {
	tool := (&ToolSet{}).cveIntel()
	if tool.Name() != "cve_intel" {
		t.Fatalf("name = %q", tool.Name())
	}
	if !tool.IsReadOnly(nil) {
		t.Fatal("tool is not read-only")
	}
}
