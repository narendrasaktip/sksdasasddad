package server

import "testing"

func TestCookieDomainMatches(t *testing.T) {
	allowed := [][2]string{
		{"kurohikotopup.com", "kurohikotopup.com"},
		{"kurohikotopup.com", ".kurohikotopup.com"},
		{"www.kurohikotopup.com", ".kurohikotopup.com"},
		{"KUROHIKOTOPUP.COM", "kurohikotopup.com"},
	}
	for _, c := range allowed {
		if !cookieDomainMatches(c[0], c[1]) {
			t.Errorf("cookieDomainMatches(%q, %q) = false, want true", c[0], c[1])
		}
	}
	denied := [][2]string{
		{"kurohikotopup.com", "example.com"},
		{"evil-kurohikotopup.com", "kurohikotopup.com"},
		{"", "kurohikotopup.com"},
		{"kurohikotopup.com", ""},
	}
	for _, c := range denied {
		if cookieDomainMatches(c[0], c[1]) {
			t.Errorf("cookieDomainMatches(%q, %q) = true, want false", c[0], c[1])
		}
	}
}

func TestNormalizeCookieHost(t *testing.T) {
	cases := map[string]string{
		"https://kurohikotopup.com/path":  "kurohikotopup.com",
		"kurohikotopup.com:443":           "kurohikotopup.com",
		" KUROHIKOTOPUP.COM. ":            "kurohikotopup.com",
		"https://www.kurohikotopup.com/a": "www.kurohikotopup.com",
	}
	for in, want := range cases {
		if got := normalizeCookieHost(in); got != want {
			t.Errorf("normalizeCookieHost(%q) = %q, want %q", in, got, want)
		}
	}
}
