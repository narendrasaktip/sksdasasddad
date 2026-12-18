---
name: dns-rebinding
description: "DNS rebinding and SSRF filter bypass testing: wildcard DNS rebinding, loopback/private IP alternates, redirect bypass, and internal service access proof."
---

# DNS Rebinding / SSRF Filter Bypass

Companion to `ssrf`. A finding needs a response from an internal-only service or a callback proving the SSRF/rebinding reached a target URL the filter should have blocked.

## Phase 1: map the filter

- Which URL parser/handler is used (is the hostname resolved once vs per request, is the IP re-checked at connect, is there a redirect follow, is userinfo/encoded host allowed)?
- Identify internal targets: `127.0.0.1`, `localhost`, `[::1]`, `169.254.169.254`, `0.0.0.0`, `10.0.0.0/8`, `.internal`, `metadata.google.internal`

## Phase 2: bypasses

- **Alternate IP encodings**: decimal (`2130706433`), octal (`0177.0.0.1`), hex (`0x7f.1`), IPv6-mapped (`::ffff:127.0.0.1`), shortened (`127.1`)
- **DNS rebinding**: a hostname you control whose DNS answer flips between a public IP and `127.0.0.1`/internal; short TTL; use a public rebinding service or your own DNS
- **Redirect bypass**: 302 from an allowed host to `http://127.0.0.1/...`; check redirect follow and re-validation
- **URL parser confusion**: `user@host`, `host%00`, `\@`, `#@`, path in userinfo, double URL-encoding
- **IPv6 / IPv4-mapped / zone IDs** bypassing an IPv4-only blocklist

## Phase 3: prove

- Show the request, the response from the internal service (banner, metadata, admin page), or the callback hit on your listener
- Keep the internal target read-only; never hit destructive endpoints

## Worker checklist

- [ ] Filter behavior characterized with a benign public callback first
- [ ] At least three alternate encodings tried per host target
- [ ] Rebind/redirect variants tested with a listener you control
- [ ] Internal response returned and recorded; no destructive endpoint touched
- [ ] `report_finding` only after internal response or callback is observed

## Penetration testing checklist

- [ ] URL parser/filter rules identified (resolve-once vs per-request, redirects)
- [ ] Alternate IP encodings and IPv6 forms tried
- [ ] DNS rebinding and redirect bypass tested
- [ ] Impact measured (metadata creds, internal admin, internal API data)
- [ ] Evidence carries request and internal response/callback
