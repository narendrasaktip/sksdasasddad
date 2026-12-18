package server

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/traffic/rewrite"
)

// The stealth rules the toggle installs must validate with the rewrite engine.
// Rule 1 carries the session-pinned UA token and common browser headers; rule
// 2 gates Sec-CH-UA* hints on a Chromium UA so Firefox/Safari never send them.
func TestStealthRuleValidates(t *testing.T) {
	rules := stealthRules(true)
	if len(rules) != 2 {
		t.Fatalf("want 2 stealth rules, got %d", len(rules))
	}
	for _, r := range rules {
		if err := rewrite.Validate(r); err != nil {
			t.Fatalf("stealth rule %q must validate: %v", r.Name, err)
		}
	}
	seen := map[string]string{}
	for _, a := range rules[0].Actions {
		if a.Type == rewrite.ActionSetHeader {
			seen[a.Name] = a.Value
		}
	}
	if seen["User-Agent"] != "{{rand_ua}}" {
		t.Fatalf("User-Agent action = %q, want {{rand_ua}}", seen["User-Agent"])
	}
	if len(rules[1].Matchers.Headers) == 0 {
		t.Fatal("client-hints rule must match a Chromium User-Agent")
	}
}

// Stealth mode adds a UA and browser-realistic launch flags to the shared
// browser; the default launch (no stealth options) stays free of them.
func TestSharedBrowserStealthArgs(t *testing.T) {
	plain := sharedBrowserArgs("/prof", "", "", "linux")
	for _, a := range plain {
		if strings.HasPrefix(a, "--user-agent=") || strings.Contains(a, "AutomationControlled") {
			t.Fatalf("default launch must not carry stealth flags: %s", a)
		}
	}
	stealth := sharedBrowserArgs("/prof", "", "", "linux", stealthBrowserOpts{UserAgent: "Mozilla/5.0 Test"})
	foundUA, foundWin := false, false
	for _, a := range stealth {
		if a == "--user-agent=Mozilla/5.0 Test" {
			foundUA = true
		}
		if a == "--window-size=1366,768" {
			foundWin = true
		}
	}
	if !foundUA || !foundWin {
		t.Fatalf("stealth launch missing args: ua=%v win=%v", foundUA, foundWin)
	}
}
