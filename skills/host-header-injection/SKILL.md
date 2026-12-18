---
name: host-header-injection
description: "Host header injection testing: Host/X-Forwarded-Host/X-Forwarded-For poisoning in password reset, routing, cache, and virtual-host selection, and impact proof."
---

# Host Header Injection

Companion to `web-cache-poisoning` and `auth-account-lifecycle`. A finding requires an observable effect — a poisoned reset link delivered, a cached redirect, an auth bypass, or a routing decision the attacker controls.

## Phase 1: find header-dependent behavior

- Send arbitrary `Host`, `X-Forwarded-Host`, `X-Forwarded-For`, `X-Original-URL`, `X-Rewrite-URL` and compare response bodies, `Location`, links, emails, `Base URL` in JSON
- Password-reset / email verification / invite endpoints: does the link in the email/response use the `Host`/`X-Forwarded-Host`?
- Absolute URL builders in JSON APIs, redirects, OpenAPI `servers`, canonical tags, JS asset URLs
- Virtual host routing / admin panel reachable only via a particular Host

## Phase 2: attacks

- **Password reset poisoning**: send reset with `X-Forwarded-Host: attacker.example` / duplicated `Host`; verify the link points to the attacker host (use a listener you control; do not take over a real account beyond the authorized test account)
- **Cache poisoning**: unkeyed Host → cached redirect/page; verify with a clean request
- **Routing/SSRF bypass**: `X-Original-URL`/`X-Rewrite-URL` to reach hidden/admin paths; absolute URI in request line
- **Access control bypass**: internal hostname in `Host` (e.g. `localhost`, internal service name) to bypass IP/host-based checks
- **Email link injection**: CRLF/parameter injection in the constructed link

## Phase 3: prove

- For reset poisoning: show the request with the injected header and the link received in the victim email/response pointing to your listener
- For routing: show the request and the response from the hidden resource

## Worker checklist

- [ ] Baseline response for normal Host captured
- [ ] `Host`, `X-Forwarded-Host`, `X-Original-URL` and duplicates tried on every candidate endpoint
- [ ] Reset/invite link read from the actual delivered message, not assumed
- [ ] Impact verified with a listener you control; no real victim harmed
- [ ] `report_finding` only after the poisoned link/response is observed

## Penetration testing checklist

- [ ] Header-dependent endpoints enumerated (reset, invite, redirect, API URL fields)
- [ ] Host routing / bypass via internal hostnames tested
- [ ] Cache poisoning via unkeyed Host tested with clean hit
- [ ] Impact measured (account takeover link, admin path access, cache redirect)
- [ ] Evidence carries request, injected header and resulting link/response
