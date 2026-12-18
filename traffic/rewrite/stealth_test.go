package rewrite

import "testing"

// The stealth UA token must expand to a realistic desktop UA, be stable per
// session key (rotating per request inside one cookie session is worse), and
// leave other values untouched.
func TestExpandStealthValue(t *testing.T) {
	a := ExpandStealthValue("{{rand_ua}}", "sess-1")
	b := ExpandStealthValue("{{rand_ua}}", "sess-1")
	if a != b {
		t.Fatalf("same session key must keep one UA: %q != %q", a, b)
	}
	if a == "{{rand_ua}}" || len(a) < 50 {
		t.Fatalf("{{rand_ua}} did not expand to a UA: %q", a)
	}
	if plain := ExpandStealthValue("application/json", "sess-1"); plain != "application/json" {
		t.Fatalf("non-token value changed: %q", plain)
	}
}

func TestStealthRuleValidates(t *testing.T) {
	r := Rule{
		Name:    "stealth test",
		Phase:   PhaseRequest,
		Actions: []Action{{Type: ActionSetHeader, Name: "User-Agent", Value: "{{rand_ua}}"}},
	}
	if err := Validate(r); err != nil {
		t.Fatalf("stealth rule must validate: %v", err)
	}
}
