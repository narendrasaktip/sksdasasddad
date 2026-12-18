---
name: cors-misconfig
description: "CORS misconfiguration testing: arbitrary origin reflection, credentials allowed, null origin, wildcard, subdomain/regex errors, preflight bypass, and cross-origin data read proof in a browser."
---

# CORS Misconfiguration

Companion to `api-security`, `csrf` and `client-side`. A CORS finding needs a cross-origin read that returns authenticated data (or a state change) in a real browser context — a reflected `Access-Control-Allow-Origin: *` without credentials is usually low value.

## Phase 1: test origin reflection

- Send `Origin: https://evil.example` (and `null`) to authenticated endpoints; compare response headers:
  - `Access-Control-Allow-Origin` equals your origin (reflection)
  - `Access-Control-Allow-Credentials: true`
  - `Access-Control-Allow-Methods`/`Headers` allow the action
- Test without cookies first (public), then with session cookie (credentialed) in a browser context; preflight `OPTIONS` with `Access-Control-Request-Method`.
- Bypass variations: subdomain/prefix/suffix (`https://target.evil.com`, `https://eviltarget.com`, `https://target.com.evil.com`), regex/parser tricks (`http://target.com.`, `https://target.com@evil.com`), `null` origin (sandboxed iframe), wildcard + credentials, origin with port/scheme mismatch.

## Phase 2: prove in a browser

- Serve a small page on an origin you control (or `data:`/`null`) that fetches the endpoint with `credentials: 'include'`; read the response and exfil/record it.
- Show the browser response body containing the victim's data (use your own test account; one cross-owner test object max) and the response headers showing ACAO+ACAC.
- For preflight-only findings: show the `OPTIONS` response and the actual cross-origin request succeeding.

## Phase 3: classify / report

- High value: credentialed cross-origin read of sensitive data or state-changing API. Low value: public data/wildcard without credentials — record as hardening note only (prompt priority discipline).
- Evidence: request with Origin header + response headers + browser PoC page output.

## Worker checklist

- [ ] Reflected origin / credentials / methods tested on authenticated endpoints
- [ ] Bypass variants (subdomain/null/regex/port) tried before calling clean
- [ ] Browser PoC with `credentials: include` executed; data read recorded
- [ ] One test account/object only; no real victim data
- [ ] Report only high-value credentialed read or state change

## Penetration testing checklist

- [ ] Origin reflection + ACAC tested with/without session
- [ ] Preflight and method/header allowances checked
- [ ] Bypass variants (subdomain/suffix/null/parser) tried
- [ ] Real-browser cross-origin read proven
- [ ] Evidence carries request/response headers and browser PoC output
