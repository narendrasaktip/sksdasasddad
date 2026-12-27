package server

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestRegressionBenchOutcome measures the task outcome taxonomy on a fixed
// matrix (findings vs no findings, goals met vs unmet, terminal vs running).
func TestRegressionBenchOutcome(t *testing.T) {
	none := FindingSeverityDTO{}
	one := FindingSeverityDTO{High: 1}
	cases := []struct {
		status               string
		paused, queued       bool
		goalsTotal, goalsMet int
		findings             FindingSeverityDTO
		want                 string
	}{
		{"done", false, false, 2, 2, one, "findings_found"},
		{"done", false, false, 2, 2, none, "no_findings"},
		{"done", false, false, 2, 1, none, "goals_unmet"},
		{"done", false, false, 2, 1, one, "partial_findings"},
		{"timeout", false, false, 2, 1, one, "partial_findings"},
		{"timeout", false, false, 2, 1, none, "goals_unmet"},
		{"failed", false, false, 0, 0, one, "failed_with_findings"},
		{"failed", false, false, 0, 0, none, "failed"},
		{"running", false, false, 0, 0, none, "in_progress"},
		{"running", true, false, 0, 0, none, "paused"},
	}
	correct := 0
	for _, c := range cases {
		if deriveTaskOutcome(c.status, c.paused, c.queued, c.goalsTotal, c.goalsMet, c.findings) == c.want {
			correct++
		}
	}
	acc := float64(correct) / float64(len(cases))
	t.Logf("METRIC outcome_accuracy=%.2f cases=%d", acc, len(cases))
	if acc < 1.0 {
		t.Fatalf("outcome bench accuracy=%.2f", acc)
	}
}

// TestRegressionBenchJSContract measures the structured JS extractor on a
// synthetic bundle: endpoint recall, signing recall and secret classification.
func TestRegressionBenchJSContract(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 unavailable")
	}
	script := filepath.Join("..", "skills", "javascript-analysis", "scripts", "js_contract.py")
	dir := t.TempDir()
	src := `const API="/api/v1/invoice/"+id;
fetch("/api/v2/pay");
axios.post("/api/v2/coupon", {code});
const sign = CryptoJS.HmacSHA256(payload, key);
const x = localStorage.getItem("auth_token");
new WebSocket("wss://api.example.test/ws");
const q = "mutation Pay { pay(id:1) }";
const stripeKey = "pk_live_abcdef1234567890";
const secret = "super_secret_signing_value_123";`
	if err := os.WriteFile(filepath.Join(dir, "app.js"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "contract.json")
	if b, err := exec.Command(python, script, dir, "--base", "https://api.example.test", "--out", out).CombinedOutput(); err != nil {
		t.Fatalf("js_contract failed: %v\n%s", err, b)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Endpoints  []map[string]any `json:"endpoints"`
		Signing    []map[string]any `json:"signing"`
		Secrets    []map[string]any `json:"secrets"`
		Websockets []map[string]any `json:"websockets"`
		Graphql    []map[string]any `json:"graphql"`
		Storage    []map[string]any `json:"storage"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	wantEndpoints := 3
	wantSigning := 1 // CryptoJS.HmacSHA256 (http calls add more hints, so >=1)
	epHit, signHit := 0, 0
	haystack := ""
	for _, e := range got.Endpoints {
		haystack += " " + e["path"].(string)
	}
	for _, want := range []string{"/api/v1/invoice/", "/api/v2/pay", "/api/v2/coupon"} {
		if containsSub(haystack, want) {
			epHit++
		}
	}
	for _, s := range got.Signing {
		if containsSub(s["hint"].(string), "CryptoJS.HmacSHA256") {
			signHit++
		}
	}
	public, secret := 0, 0
	for _, s := range got.Secrets {
		switch s["kind"] {
		case "public_by_design":
			public++
		case "candidate_secret":
			secret++
		}
	}
	epRecall := float64(epHit) / float64(wantEndpoints)
	t.Logf("METRIC js_endpoint_recall=%.2f js_signing_hit=%d websockets=%d graphql=%d storage=%d public_keys=%d candidate_secrets=%d",
		epRecall, signHit, len(got.Websockets), len(got.Graphql), len(got.Storage), public, secret)
	if epRecall < 1.0 || signHit < wantSigning || len(got.Websockets) < 1 || len(got.Graphql) < 1 || len(got.Storage) < 1 || public < 1 || secret < 1 {
		t.Fatalf("js contract bench below bar: %+v", got)
	}
}

func containsSub(s, sub string) bool {
	if len(sub) == 0 {
		return true
	}
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
