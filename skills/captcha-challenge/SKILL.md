---
name: captcha-challenge
description: "Invoke skill when a CAPTCHA, Turnstile, hCaptcha/reCAPTCHA, OTP, email-verification or similar human-check wall blocks the engagement: identify the check type, use the shared browser with ask_operator for a human-assisted solve, preserve the resulting session/token, test token reuse and client-side enforcement, and prove the access unlocked."
---

# CAPTCHA / Challenge Wall Testing

Companion to `cloudflare-clearance`, `auth-account-lifecycle` and `wf-bypass`. A human-check wall is an access condition, not a vulnerability by itself. A finding exists only when you show the check is **enforced only client-side**, the token/challenge can be **replayed/forged/reused**, or an endpoint behind it is reachable without the check.

## Boundaries

- Automate first: run the bypass probes below and try the headless browser (`harvest_clearance.js` / `browser_exec.js`); never ask the operator to run a browser-console snippet or command the worker can execute. The shared browser + `ask_operator` is only for a genuinely interactive CAPTCHA/Turnstile/OTP a human must solve; do not break or automate captcha solving itself.
- Stay within scope and rate limits — repeated failed challenge attempts can lock the account or ban the egress IP.
- Never solve a challenge for a third party or hand over a solved session to anyone outside the engagement.
- Record which browser/egress earned the session; the token is usually bound to one of them.

## Phase 1: identify the wall

- Which check: reCAPTCHA v2/v3, hCaptcha, Cloudflare Turnstile, text/image CAPTCHA, email/SMS OTP, magic link, device check
- Where it sits: before login, before registration, on a specific action (transfer, redeem, comment), or on every API call
- Look for the enforcement point:
  - Is the challenge token (`g-recaptcha-response`, `cf-turnstile-response`, `h-captcha-response`, `captcha`, `otp`) verified **server-side** on the protected endpoint?
  - Or does the client UI simply require a widget and the API accepts requests without a token?
- Inspect the JS bundle / network calls for the verify endpoint and whether the token is sent with the action request.

## Phase 2: try to bypass without the human check

- Call the protected endpoint directly (fresh session, valid auth if available) **without** the token/field → observe whether it succeeds (client-side-only enforcement = finding)
- Replay a token that was already consumed (one-time vs reusable) from a second session/account
- Try an obviously wrong/empty/random token — compare the server response with a missing token
- Try `token`/`captcha`/`otp` parameter omission, `null`, empty string, `0`, duplicate parameter, alternate content-type (form vs JSON)
- Test OTP: reuse the same code, replay after expiry, try another user's OTP, check whether the OTP is bound to session/user, brute force bounded 4-6 digit if no rate limit (see `ratelimit-bypass`)
- Check the verify endpoint itself (`/verify`, `/api/captcha/verify`) for missing auth / token reuse / response tampering (`success:true` injection)

### Automated bypass probe (no solver)

`skills/captcha-challenge/scripts/captcha_bypass.py` sends the same protected request with the token variant-by-variant and prints each response side by side: omitted, empty, null, random, replayed. Use it first — cheaper and proves the bypass without any solving.

```bash
python3 skills/captcha-challenge/scripts/captcha_bypass.py --url https://target/api/action \
  --body '{"user":"test","g-recaptcha-response":"{token}","amount":1}' \
  --token-field g-recaptcha-response --mode suite --cookie-jar /workspace/cookies.json
# replay a real token (captured from a solved session / network):
#   --mode replay --token '<the token>'
```

Compare each response against the protected action's success signal (status/body/new data). A 200 with a real state change on `omit`/empty/random means the server never verified the token.

### Deep verification bypass checks (no image solving)

- **Alternate endpoints**: mobile/GraphQL/legacy `/v1` endpoint that accepts the same action without the challenge field; API used by the web app before CAPTCHA was added.
- **Vendor test keys**: a page configured with Google's reCAPTCHA test site key / test secret always passes — confirm with the site key visible in the page source and a known test token flow.
- **Server verification gap**: the app sends the token to the vendor from the browser and trusts the client's `success:true` / does not call `siteverify` server-side; tamper a request (e.g. `success:true` in the verify call body, or skip the verify call and call the action).
- **Token class/scope confusion**: token minted for site A accepted by site B; token for a different action/sitekey accepted (the verify call passes a wrong secret/empty secret).
- **Race/double spend**: send the same token concurrently (single-packet/last-byte sync — see `race-conditions`); check if one-time tokens are consumed atomically.
- **Bound-identity checks**: token bound to IP/UA/session? replay from another session/cookie; if accepted, that is a token-theft amplification.
- **OTP specifics**: `0`/`null`, length mismatch, leading zeros, sending the OTP request twice (last code wins), verifying another user's code, resetting the OTP state with a new `request-otp` call.
- **Client-side widget only**: the action request has no token field at all — only the UI blocks the button; call the API directly (already covered by the probe).

### External solver services (only when authorized and necessary)

If a real challenge cannot be bypassed and the engagement permits a paid solver, the operator sets the key out of band in the worker environment (never in a target request, never in the repo):

```bash
export CAPTCHA_SOLVER_API_KEY=...          # or set in System Settings → Skill API keys
# System Settings also stores CAPTCHA_SOLVER_PROVIDER (2captcha | capsolver); empty key = solver off
export CAPTCHA_SOLVER_PROVIDER=2captcha    # or capsolver
python3 skills/captcha-challenge/scripts/captcha_solver.py --type recaptcha-v2 \
  --url https://target/login --sitekey 6Lc...
# types: recaptcha-v2 | recaptcha-v3 (--action) | turnstile | hcaptcha | image (--image file)
# prints {"token":"..."} — submit it in the real request via http_client.py
```

Rules: prefer `captcha_bypass.py` and shared-browser + `ask_operator` first; the solver is a fallback, costs money, and the key is sent only to the solver service. Never embed keys or engagement URLs in places that leak to third parties without operator approval.

## Phase 3: human-assisted solve via the shared browser

- Open the flow in the shared browser (playwright-cli / browser MCP) through the task's egress proxy.
- When the widget or OTP wall appears, call `ask_operator` with the exact URL and what is needed (e.g. "solve the Turnstile on this page", "paste the email OTP") and wait.
- After the operator solves it, don't reload unnecessarily: the solved session/token lives in the browser context.
- Capture the session/token state:
  - Cookies (`context.cookies(['https://target'])` → JSON)
  - The token value from the page / network request (`g-recaptcha-response`, `cf-turnstile-response`, OTP)
  - The protected response body proving the wall was passed
- Replay from the same egress/UA (`http_client.py --cookie-jar ...`) only while the token/session lifetime is valid; re-harvest rather than hammering.

## Proof / reporting

- Client-side only: request + response showing the protected action succeeded with no token/check.
- Token bypass: replayed/forged token accepted by the server, with the test account/object ids and the resulting state change.
- Human-assisted access is **not** a finding by itself — it is prerequisite access for the real vulnerability behind the wall. Report only the bypassed check with its mechanism and impact.

## Worker checklist

- [ ] Check type and enforcement point identified (server-side verify vs client UI)
- [ ] Protected endpoint called directly without the token before using the operator path
- [ ] Token replay/expiry/other-user reuse tested within bounds
- [ ] Shared browser + ask_operator used for legitimate human-assisted access when needed
- [ ] Session/token/egress recorded; no repeated failed attempts
- [ ] `report_finding` only when enforcement is bypassed or the wall is proven client-only

## Penetration testing checklist

- [ ] CAPTCHA/Turnstile/OTP type and trigger action mapped
- [ ] Server-side verification presence confirmed (token required on action?)
- [ ] Missing/wrong/replayed/other-user token variants tested
- [ ] OTP rate limit and binding (session/user/expiry) tested within bounds
- [ ] Impact measured (action executed / protected data returned)
- [ ] Evidence carries request, response and token/session context
