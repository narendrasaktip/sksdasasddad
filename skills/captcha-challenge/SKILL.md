---
name: captcha-challenge
description: "Invoke skill when a CAPTCHA, Turnstile, hCaptcha/reCAPTCHA, OTP, email-verification or similar human-check wall blocks the engagement: identify the check type, use the shared browser with ask_operator for a human-assisted solve, preserve the resulting session/token, test token reuse and client-side enforcement, and prove the access unlocked."
---

# CAPTCHA / Challenge Wall Testing

Companion to `cloudflare-clearance`, `auth-account-lifecycle` and `wf-bypass`. A human-check wall is an access condition, not a vulnerability by itself. A finding exists only when you show the check is **enforced only client-side**, the token/challenge can be **replayed/forged/reused**, or an endpoint behind it is reachable without the check.

## Boundaries

- Use the operator-assisted path first: the shared browser + `ask_operator` is the authorized way past a human check. Do not attempt to break or automate captcha solving.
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
