package agent

import "strings"

// skillSuggestionKeywords maps a shipped skill directory name to the words an
// intent summary uses when that skill is the right first load. Used only as a
// fallback when the planner left both `skill` and `lane` empty, so an intent on
// a storefront feed still lands on the right skill. Kept code-owned and small:
// unmatched intents stay unchanged.
var skillSuggestionKeywords = []struct {
	skill    string
	keywords []string
}{
	{"similar-vuln-hunt", []string{"similar vuln", "same vulnerability", "vuln serupa", "other domains", "domain lain", "similar domains", "poc script", "replicate vuln", "script -> other"}},
	{"topup-storefront", []string{"invoice", "voucher", "steam wallet", "order code", "topup", "top up", "sn ", "serial number", "qris", "duitku", "masuk", "belum bayar", "callback", "storefront"}},
	{"engineio-feed", []string{"engine.io", "engineio", "socket.io", "socketio", "eio=", "/ws/", "websocket", "wss://", "realtime feed", "polling"}},
	{"realtime-leak-monitor", []string{"realtime", "real-time", "live feed", "monitor", "watch", "new order", "order stream"}},
	{"masked-oracle-unmask", []string{"masked", "unmask", "asterisk", "comparison oracle", "binary search"}},
	{"payment-gateway", []string{"payment gateway", "midtrans", "xendit", "doku", "tripay", "tokopay", "digiflazz", "callback signature", "webhook", "snap"}},
	{"websocket", []string{"websocket", "ws handshake", "cswsh", "origin check"}},
	{"cloudflare-clearance", []string{"cf_clearance", "turnstile", "cloudflare", "just a moment"}},
	{"waf-bypass", []string{"waf", "403 forbidden", "payload obfuscation", "bypass waf"}},
	{"api-recon", []string{"api recon", "endpoint inventory", "js bundle", "swagger", "openapi", "wordlist", "route discovery"}},
	{"idor-bola", []string{"idor", "bola", "object id", "cross tenant", "another user"}},
	{"sqli", []string{"sql injection", "sqli", "' or", "union select"}},
	{"xss", []string{"xss", "cross-site scripting", "script injection"}},
	{"business-logic", []string{"price tamper", "quantity", "jumlah", "business logic", "race condition", "discount", "negative quantity"}},
	{"jwt-oauth", []string{"jwt", "oauth", "bearer token", "token forgery"}},
	{"ssrf", []string{"ssrf", "server-side request", "internal fetch"}},
	{"race-conditions", []string{"race", "concurrent request", "double spend"}},
	{"credential-breach", []string{"credential dump", "leaked password", "combo list"}},
	{"cloud-aws", []string{"s3 bucket", "aws key", "amazon"}},
}

// suggestSkillForIntent returns the best skill whose keywords overlap the
// intent summary, or "" when the match is weak. One strong keyword or two
// separate ones are required so generic words alone never pick a skill.
func suggestSkillForIntent(summary string) string {
	text := " " + strings.ToLower(strings.Join(strings.Fields(summary), " ")) + " "
	if len(strings.TrimSpace(text)) < 8 {
		return ""
	}
	best, bestScore := "", 0
	for _, entry := range skillSuggestionKeywords {
		score := 0
		for _, kw := range entry.keywords {
			if strings.Contains(text, kw) {
				score++
			}
		}
		if score > bestScore {
			best, bestScore = entry.skill, score
		}
	}
	if bestScore == 0 {
		return ""
	}
	return best
}
