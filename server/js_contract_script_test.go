package server

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestJSContractScript(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 unavailable")
	}
	script := filepath.Join("..", "skills", "javascript-analysis", "scripts", "js_contract.py")
	if _, err := os.Stat(script); err != nil {
		t.Fatalf("script missing: %v", err)
	}
	dir := t.TempDir()
	src := `fetch("/api/v1/order/"+id); axios.post("/api/v2/pay",{amount:1});
const stripeKey = "pk_live_1234567890123456";
const sig = CryptoJS.HmacSHA256(data, "s3cr3tvalue");
localStorage.getItem("token");
new WebSocket("wss://t.example/socket");
const q = "query Me { viewer { id } }";`
	if err := os.WriteFile(filepath.Join(dir, "app.js"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "contract.json")
	cmd := exec.Command(python, script, dir, "--base", "https://t.example", "--out", out)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("script failed: %v\n%s", err, b)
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
		t.Fatalf("invalid json: %v", err)
	}
	if len(got.Endpoints) < 2 || len(got.Websockets) != 1 || len(got.Graphql) != 1 || len(got.Storage) != 1 {
		t.Fatalf("unexpected extraction: %+v", got)
	}
	foundCrypto, foundPublic := false, false
	for _, s := range got.Signing {
		if hint, _ := s["hint"].(string); hint == "crypto: CryptoJS.HmacSHA256" {
			foundCrypto = true
		}
	}
	for _, s := range got.Secrets {
		if kind, _ := s["kind"].(string); kind == "public_by_design" {
			foundPublic = true
		}
	}
	if !foundCrypto || !foundPublic {
		t.Fatalf("signing/secret classification: crypto=%v public=%v secrets=%+v", foundCrypto, foundPublic, got.Secrets)
	}
}
