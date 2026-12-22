package db

import (
	"strings"
	"testing"
)

func TestDeriveTaskProfileTopupClassification(t *testing.T) {
	p := DeriveTaskProfile(
		"Pentest www.bangjeff.com",
		"Assess www.bangjeff.com: obtain unmasked invoice order, realtime new order feed, and Steam Wallet voucher payment bypass. Target uses Next.js behind Cloudflare.",
	)
	if p.BusinessCategory != "game-topup" || p.BusinessModel != "digital-voucher-checkout" {
		t.Fatalf("category/model = %q/%q, want game-topup/digital-voucher-checkout", p.BusinessCategory, p.BusinessModel)
	}
	has := func(list []string, want string) bool {
		for _, v := range list {
			if v == want {
				return true
			}
		}
		return false
	}
	for _, s := range []string{"invoice", "order", "realtime", "payment", "voucher"} {
		if !has(p.Surfaces, s) {
			t.Errorf("surfaces missing %q: %v", s, p.Surfaces)
		}
	}
	for _, tech := range []string{"nextjs", "cloudflare"} {
		if !has(p.TechStack, tech) {
			t.Errorf("tech_stack missing %q: %v", tech, p.TechStack)
		}
	}
	if !has(p.PaymentFlow, "voucher-code") {
		t.Errorf("payment_flow missing voucher-code: %v", p.PaymentFlow)
	}
	if p.Confidence != "medium" {
		t.Fatalf("confidence = %q, want medium", p.Confidence)
	}
}

func TestDeriveTaskProfileUnknownStaysGeneral(t *testing.T) {
	p := DeriveTaskProfile("Pentest a host", "Assess 203.0.113.9 for exposed services")
	if p.BusinessCategory != "general" || p.BusinessModel != "unknown" {
		t.Fatalf("unknown target = %+v", p)
	}
	if p.Confidence != "low" {
		t.Fatalf("confidence = %q, want low", p.Confidence)
	}
}

func TestDerivePatternCardDistillsVerifiedFinding(t *testing.T) {
	tid := int64(2)
	f := &DBFinding{
		ID:                 25,
		TaskID:             &tid,
		VulnClass:          "idor",
		Name:               "Unauthenticated realtime invoice exposure on api-bisnis.vocagame.com",
		Summary:            "New order appears in feed and full invoice is readable without auth",
		Severity:           "medium",
		PoELevel:           3,
		VerificationStatus: VerificationVerified,
		Counterevidence:    "requires a fresh order row",
	}
	card := DerivePatternCard(f, TaskProfile{BusinessCategory: "game-topup", TechStack: []string{"nextjs"}})
	if card == nil {
		t.Fatal("nil card")
	}
	if card.VulnClass != "idor" || card.Surface != "realtime" || card.BusinessCategory != "game-topup" || card.Confidence != "high" || card.SourceFindingID != 25 {
		t.Fatalf("card = %+v", card)
	}
	if !strings.Contains(card.Pitfalls, "fresh order") {
		t.Fatalf("pitfalls = %q", card.Pitfalls)
	}
}

func TestPatternConfidenceUsesFeedback(t *testing.T) {
	if got := patternConfidence("high", 1, 0); got != "high" {
		t.Fatalf("base = %q, want high", got)
	}
	if got := patternConfidence("high", 3, 0); got != "very-high" {
		t.Fatalf("successes = %q, want very-high", got)
	}
	if got := patternConfidence("high", 1, 2); got != "low" {
		t.Fatalf("fails = %q, want low", got)
	}
	if got := patternConfidence("high", 2, 1); got != "medium" {
		t.Fatalf("mixed = %q, want medium", got)
	}
}
