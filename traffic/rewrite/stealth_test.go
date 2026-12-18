package rewrite

import "testing"

// The stealth UA token must expand to a realistic desktop UA and leave other
// values untouched; a rule carrying the token must still validate.
func TestExpandStealthValue(t *testing.T) {
	got := ExpandStealthValue("{{rand_ua}}")
	if got == "{{rand_ua}}" || len(got) < 50 {
		t.Fatalf("{{rand_ua}} did not expand to a UA: %q", got)
	}
	if plain := ExpandStealthValue("application/json"); plain != "application/json" {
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
