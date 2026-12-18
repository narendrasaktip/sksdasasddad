---
name: open-redirect
description: "Open redirect testing: redirect parameter discovery, validation bypass (scheme-relative, userinfo, encoding, double slash, CRLF), redirect chain abuse in OAuth/SSO, and impact proof."
---

# Open Redirect

Companion to `csrf` and `jwt-oauth`. A redirect is a finding when an attacker-controlled destination is reached from a trusted origin — the response must actually redirect to the controlled URL.

## Phase 1: find redirect sinks

- Parameters: `next`, `redirect`, `redirect_uri`, `url`, `return`, `return_to`, `continue`, `dest`, `callback`, `goto`, `target`, `view`
- Auth flows: login/logout, OAuth `redirect_uri`, password reset, email confirmation, SSO callbacks
- Any `Location`/`Refresh` response header or meta refresh controlled by input

## Phase 2: bypass validation

- Absolute external URLs vs relative: `//evil.com`, `\\evil.com`, `///evil.com`, `https:evil.com`, `https://evil.com@target.com`, `%2F%2F`, `%5C`, mixed case scheme, whitespace/control chars
- Allowed-domain suffix tricks: `target.com.evil.com`, `evil.com/target.com`, `target.com@evil.com`
- Path confusion: `/redirect/../`, `?next=https://evil.com` encoded twice
- Header injection: CRLF in the redirect target to alter `Location` (`%0d%0a`)

## Phase 3: prove and assess impact

- Show the 302/301 `Location` pointing to your controlled endpoint (use a benign test domain or a listener you control)
- Chain into OAuth/SSO token leakage or password-reset token theft when the engagement allows; measure what an attacker gains (token, session, account takeover)
- Report only the redirect that actually fires; a blocked payload is a negative observation

## Worker checklist

- [ ] Baseline redirect behavior recorded
- [ ] At least three bypass encodings attempted per parameter
- [ ] Actual `Location` header verified against the controlled destination
- [ ] Chain impact measured where authorized (OAuth token, reset token)
- [ ] `report_finding` only after the redirect actually fires to the controlled target

## Penetration testing checklist

- [ ] Redirect params and headers enumerated from auth and app flows
- [ ] Scheme-relative, userinfo, encoding, suffix and CRLF bypasses tried
- [ ] OAuth/SSO redirect_uri validation tested
- [ ] Impact chained to credential/token theft when in scope
- [ ] Evidence carries request and the exact Location response
