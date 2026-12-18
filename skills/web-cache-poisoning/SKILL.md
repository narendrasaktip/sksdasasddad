---
name: web-cache-poisoning
description: "Web cache poisoning and cache deception testing: unkeyed header/query/body inputs, cache key discovery, reflected-XSS amplification, and cache-deception privilege confusion."
---

# Web Cache Poisoning

Companion to `http-smuggling` and `waf-bypass`. A cache bug is proven when a poisoned response is later returned to a different request (or cached data is exposed) — show the stored response and the victim request that hits it.

## Phase 1: find the cache

- Check `X-Cache`, `Age`, `CF-Cache-Status`, `X-Varnish`, `Server-Timing`; compare request 1 and 2 timing and headers
- Map cache rules: static extensions, directories, query-string handling, host/path normalization
- Identify the cache key: method, host, path, query params, cookies — and what is *not* keyed (headers, body, extra params)

## Phase 2: find unkeyed inputs

- Headers: `X-Forwarded-*`, `X-HTTP-Method-Override`, `Origin`, `Referer`, `User-Agent`, `Accept-Language`, custom `X-*`
- Query params on cacheable paths (ordering, `?x=`, fragment, path segments)
- Inspect the response for reflections of the input (canonical link, meta, JSON error, redirect Location)

## Phase 3: prove

- Poison with a benign unique marker first (e.g. a unique string reflected in a header/body), then request the same key from a clean session and show the marker returned
- Escalate to stored XSS / open redirect amplification only within scope; never serve content to other real users
- Cache deception: request `/account` with an appended static extension (`/account.css`, `/account.jpg.` etc.) and check whether the authenticated body is cached publicly; verify with a clean unauthenticated request
- Report the exact poison request, the cache hit request, and the unique marker proof

## Worker checklist

- [ ] Cache behavior measured (hit/miss headers + timing) before probing unkeyed inputs
- [ ] Unique marker used to prove reflection and cache storage
- [ ] Clean unauthenticated hit confirms the poisoned/deceived response
- [ ] No real user traffic affected; test data reversible
- [ ] `report_finding` only after the clean hit returned the marker or cached secret

## Penetration testing checklist

- [ ] Cache key understood (what is keyed vs unkeyed)
- [ ] Header, query, method and path-normalization inputs tried
- [ ] Cache deception (static extension / path confusion) tested on authenticated routes
- [ ] Escalation impact measured (XSS, redirect, data exposure)
- [ ] Evidence carries poison request, cache hit, and clean victim request
