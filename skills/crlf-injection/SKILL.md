---
name: crlf-injection
description: "CRLF injection and response splitting testing: header/response splitting via path, query, cookie and body inputs; log injection; redirect/header manipulation; and impact proof."
---

# CRLF Injection

Companion to `http-smuggling`. CRLF injection is proven when a new header line or a split response actually appears because of the injected `\r\n` — the raw response must show it.

## Phase 1: find inputs that reach headers or logs

- Path and filename inputs (`/redirect/%0d%0a...`, `/file/name%0d%0a`)
- Query params reflected into `Location`, `Set-Cookie`, `Content-Disposition`, `X-*` headers
- Cookie values, Host, Referer, User-Agent, forwarded headers
- Any input written to access logs (log injection) and later rendered

## Phase 2: inject

- Encodings: `%0d%0a`, `%0a`, `%0d`, `\r\n` in paths, `%250d%250a` double-encoded, Unicode line separators when the stack decodes them
- Targets: add a header (`X-Injected: 1`), set a cookie, split the response with a second status line, alter `Location`
- Distinguish reflected-header echo from a real second header: parse the raw response, count the headers

## Phase 3: prove impact

- Show the raw response containing the injected header/status line created by your input
- Impact: response splitting, session fixation via injected `Set-Cookie`, XSS via header content, cache poisoning, log forging
- Report the exact input encoding and the raw response bytes/line

## Worker checklist

- [ ] Raw response (not just parsed) inspected for the injected line
- [ ] At least three CRLF encoding variants attempted per input
- [ ] Reflection vs real header splitting distinguished
- [ ] Downstream impact tested within scope (cookie set, redirect, cache)
- [ ] `report_finding` only after the injected header/response split is shown

## Penetration testing checklist

- [ ] Header-reaching inputs enumerated from redirect/redirect-uri/file/cookie handling
- [ ] Encoding and double-encoding bypasses tried
- [ ] Log injection path checked where logs are rendered to users
- [ ] Impact measured (split response, cookie injection, cache poisoning)
- [ ] Evidence carries the input and the raw response with the injected line
