package server

import (
	"testing"

	"github.com/Autumn-27/artex/traffic/rewrite"
)

// The stealth rule the toggle installs must validate with the rewrite engine
// and carry the random-UA placeholder plus browser identity headers.
func TestStealthRuleValidates(t *testing.T) {
	r := stealthRule(true)
	if err := rewrite.Validate(r); err != nil {
		t.Fatalf("stealth rule must validate: %v", err)
	}
	seen := map[string]string{}
	for _, a := range r.Actions {
		if a.Type == rewrite.ActionSetHeader {
			seen[a.Name] = a.Value
		}
	}
	if seen["User-Agent"] != "{{rand_ua}}" {
		t.Fatalf("User-Agent action = %q, want {{rand_ua}}", seen["User-Agent"])
	}
	if seen["Accept-Language"] == "" {
		t.Fatal("stealth rule must set Accept-Language")
	}
}
