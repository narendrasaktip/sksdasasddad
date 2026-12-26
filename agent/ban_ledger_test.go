package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestSuggestSkillForIntent(t *testing.T) {
	cases := []struct {
		summary string
		want    string
	}{
		{"Watch new Steam Wallet invoice orders on the public feed", "topup-storefront"},
		{"Handshake to https://ws.example.com/ws/?EIO=4&transport=polling returns 403", "engineio-feed"},
		{"Find masked order ids via comparison oracle and unmask hidden segment", "masked-oracle-unmask"},
		{"Check cross-tenant object access on the invoice id (IDOR)", "topup-storefront"},
		{"Generic route reconnaissance with no keywords", ""},
	}
	for _, c := range cases {
		if got := suggestSkillForIntent(c.summary); got != c.want {
			t.Errorf("suggestSkillForIntent(%q) = %q, want %q", c.summary, got, c.want)
		}
	}
}

func TestIntentSkillDirectiveSuggestsWhenUnset(t *testing.T) {
	payload, _ := json.Marshal(map[string]any{
		"summary": "Unmask invoice order data from the public feed for another user's order",
	})
	directive := intentSkillDirective(&db.Node{ID: 1, Payload: payload})
	if !strings.Contains(directive, "topup-storefront") {
		t.Fatalf("directive = %q, want a topup-storefront suggestion", directive)
	}
	// An explicit planner skill still wins over the suggestion.
	explicit, _ := json.Marshal(map[string]any{
		"summary": "Unmask invoice order data from the public feed",
		"skill":   "idor-bola",
	})
	if d := intentSkillDirective(&db.Node{ID: 2, Payload: explicit}); !strings.Contains(d, `"idor-bola"`) {
		t.Fatalf("explicit skill must win, got %q", d)
	}
}

func TestBanLedgerEscalationAndIntentCheck(t *testing.T) {
	resetBanLedger()
	t.Cleanup(resetBanLedger)

	class, ok := banSignature("HTTP/1.1 403 Forbidden\r\ncf-ray: 123-SIN\r\nyou have been blocked")
	if !ok || !strings.Contains(class, "edge") {
		t.Fatalf("banSignature = %q,%v; want edge class", class, ok)
	}
	if _, ok := banSignature("HTTP/1.1 200 OK\r\n\r\n{\"items\":[]}"); ok {
		t.Fatalf("200 response must not look like a ban")
	}
	hosts := hostsInText("curl https://api.shop.example/v3/user/invoice failed")
	if len(hosts) != 1 || hosts[0] != "api.shop.example" {
		t.Fatalf("hostsInText = %v", hosts)
	}

	// One hit is not a ban yet.
	if blocked := noteHostBlock(77, []string{"api.shop.example"}, "edge/cdn block"); len(blocked) != 0 {
		t.Fatalf("first hit must not block: %v", blocked)
	}
	// Second hit blocks for banTTL.
	if blocked := noteHostBlock(77, []string{"api.shop.example"}, "edge/cdn block"); len(blocked) != 1 {
		t.Fatalf("second hit must block, got %v", blocked)
	}
	ts := &ToolSet{taskID: 77}
	if err := ts.checkBannedHostIntent(intentItem{Summary: "Retry the invoice endpoint on https://api.shop.example/v3/user/invoice"}); err == nil {
		t.Fatalf("intent on a blocked host must be refused")
	}
	// Another host on the same task still passes.
	if err := ts.checkBannedHostIntent(intentItem{Summary: "Probe https://other.shop.example/login"}); err != nil {
		t.Fatalf("unintended block: %v", err)
	}
	// Another task is unaffected.
	if class, _, ok := bannedHostState(78, "api.shop.example"); ok {
		t.Fatalf("ban leaked across tasks: %s", class)
	}
}
