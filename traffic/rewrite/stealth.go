package rewrite

import (
	"crypto/sha256"
	"encoding/binary"
	"strings"
)

// stealthUA is a small pool of current desktop browser User-Agent strings used
// by the stealth rewrite rule's {{rand_ua}} token. The selection is pinned to
// the client connection's session key (see UAForSession) so one session keeps
// one coherent UA for its lifetime — rotating UA per request inside one cookie
// session is itself a stronger fingerprint than a steady UA.
var stealthUA = []string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
	"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
	"Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
}

// UAForSession returns a browser UA chosen deterministically from the session
// key: the same connection keeps the same UA, different connections differ.
// Empty key falls back to the first entry so an unkeyed flow is still stable.
func UAForSession(key string) string {
	if key == "" {
		return stealthUA[0]
	}
	sum := sha256.Sum256([]byte(key))
	n := binary.LittleEndian.Uint64(sum[:8])
	return stealthUA[n%uint64(len(stealthUA))]
}

// ExpandStealthValue replaces the stealth placeholder tokens in an action
// value. {{rand_ua}} picks the session-pinned UA (sessionKey comes from the
// client connection via Input.SessionKey); every other value passes through
// unchanged.
func ExpandStealthValue(v, sessionKey string) string {
	if !strings.Contains(v, "{{rand_ua}}") {
		return v
	}
	return strings.ReplaceAll(v, "{{rand_ua}}", UAForSession(sessionKey))
}
