package rewrite

import (
	"crypto/rand"
	"encoding/binary"
	"strings"
)

// stealthUA is a small pool of current desktop browser User-Agent strings used
// by the stealth rewrite rule's {{rand_ua}} token. Kept short, varied across
// browsers/OS, and realistic: a single fixed UA repeated across every request
// is itself a fingerprint. Updated by hand — stale UAs are worse than fewer of
// them (a 2-year-old Chrome version stands out on a JA3/UA check).
var stealthUA = []string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
	"Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
}

// ExpandStealthValue replaces the stealth placeholder tokens in an action
// value. Currently {{rand_ua}} picks a random browser User-Agent per call;
// every other value passes through unchanged. Exported so callers can explain
// the token in rule notes.
func ExpandStealthValue(v string) string {
	if !strings.Contains(v, "{{rand_ua}}") {
		return v
	}
	return strings.ReplaceAll(v, "{{rand_ua}}", randomStealthUA())
}

func randomStealthUA() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return stealthUA[0]
	}
	return stealthUA[binary.LittleEndian.Uint64(b[:])%uint64(len(stealthUA))]
}
