package agent

// targetResponseTriageBlock is a code-owned prompt block appended by
// noiseProfileBlock (worker, planner, chat) so every agent reads a 403/429,
// a list-vs-detail mismatch and mid-task drift the same way. It carries no
// target data.
//
// Load-bearing rules (field evidence from aajstore.id, botakstore, gamestoreindonesia):
//   - 403 + "Akses ditolak" / {"error":"IP_BANNED"} / cf-ray block / 4544 bodies
//     are bans that punish retries; a signature or captcha endpoint is one-shot
//     per IP. Classify and route, never re-fire.
//   - list endpoints often mask less than detail endpoints (and the reverse);
//     both are findings.
//   - state/price/quantity changes prove nothing from an echo; read back the
//     persisted object through another endpoint.
//   - a mid-task shape change (new status, new error, route 404, header added)
//     is remediation or drift: timestamp it, retest sibling surfaces, keep the
//     earlier evidence.
const targetResponseTriageBlock = "\n\n[Target response triage — applies to every probe]\n" +
	"- **403/429 is a verdict, not noise.** On the first blocked response for a host, stop that probe ladder and classify it before probing again: app-level ban (small HTML/JSON refusal such as \"Akses ditolak\" or {\"error\":\"IP_BANNED\"}), edge/CDN block (cf-ray / \"you have been blocked\" / a body length different from the app refusal), or per-route auth/throttle (session/XSRF cookies still issued next to a 404). Record one record_fact with the classification, body length and marker headers, then route around it (change surface) or wait for the operator to change egress. Never retry the same request, never raise the rate to get past it, never parallelize. Endpoints that mint a signature or captcha are one-shot per IP.\n" +
	"- **List vs detail parity.** Compare the collection endpoint and the single-object endpoint before concluding what leaks. The list frequently masks less (or more) than the detail; both surfaces are separate evidence.\n" +
	"- **Proof is read-back, never echo.** After any state, price, quantity or status change, fetch the persisted object through a different endpoint or re-read the listing and compare. A response echoing what you sent proves nothing.\n" +
	"- **Measured impact belongs in the finding.** State the counts you actually observed (rows, unmasked fields, voucher codes, request count) and the requests that produced them; a capability description without numbers is weaker evidence.\n" +
	"- **Mid-task drift is a fact, not a failed finding.** When a target changes shape (new status code, new error, route 404, added header, product removed), record a timestamped fact, retest the sibling surfaces (rendered page, API, PDF/export), and keep earlier evidence instead of overwriting it.\n" +
	"- **Negative results are coverage.** A tested-and-clean class goes to record_coverage / record_fact with the request that settled it, so the next intent does not repeat it."

// targetResponseTriage returns the triage block for prompt assembly.
func targetResponseTriage() string { return targetResponseTriageBlock }
