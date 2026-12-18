---
name: stealth
description: "Invoke skill when the engagement requires evading target-side attribution or active defense (WAF/bot detection, honeypot aversion, JA3/UA checks): browser-identity headers, rate pacing, TLS/HTTP fingerprint consistency, and hygiene of callback URLs, payloads and tool defaults."
---

# Stealth / Attribution Evasion

Companion to `waf-bypass` and `ratelimit-bypass`. The goal is that a defender cannot trivially attribute the traffic to the automation stack: not the User-Agent, not the TLS fingerprint, not the burst shape, not the callback domain.

## Boundaries

- Attribution hygiene changes the *fingerprint*, not the authorization. Stay inside the task scope and operation constraints; never use a third party's identity or infrastructure.
- Do not fabricate source attribution to a real organisation; neutral, generic browser profiles only.
- A stealth measurement is not a finding; keep steering toward the vulnerability goal.

## What the target can see

1. **Source IP** — the host/VPS egress address. Only `global_proxy` (or the sandbox per-task egress proxy) changes this; no header rule can.
2. **User-Agent + headers** — `curl/8.x`, `Go-http-client/1.1`, `HeadlessChrome/...`, `nuclei`, `ffuf`, `python-requests`, and header sets missing browser fields.
3. **TLS/HTTP fingerprint** — Go net/http and curl have distinct JA3/JA4; only a real Chromium or an impersonating TLS client looks like a browser.
4. **Behaviour** — burst rate, concurrency per host, scan order, repeated identical probes, 4xx storms.
5. **Application markers** — default wordlists/templates, canned payloads, callback URLs carrying tool/agent names or task ids.

## In this platform (stealth mode)

- The `stealth_mode` setting (GET/PUT `/api/stealth`) installs the `[stealth] browser identity headers` rewrite rule: random desktop User-Agent per request plus `Accept`, `Accept-Language`, `Sec-CH-UA*`, `Upgrade-Insecure-Requests`. It also forces the `quiet` noise profile (2 rps, 1 in-flight, jitter).
- **Check the egress**: `GET /api/stealth` reports `egress_proxy_set`. With stealth on and no `global_proxy`, the target still sees the panel's IP — set `global_proxy` (or the task egress scope) before probing a hostile target.
- Do NOT set `config.task_user_agents` for a stealth engagement: it sends the labelled `ARTEX-Assessment/1.0` User-Agent.
- Pacing: obey the noise-profile block in the system prompt; the capture proxy paces marked traffic (WebFetch/curl/wget/python through the proxy) but `nmap` and other raw-socket tools bypass it — pass their own rate flags.

## Tool selection by target posture

- **Browser-facing target with WAF/Cloudflare**: drive probes through the shared browser (playwright-cli) instead of `curl`; set a real desktop UA (`--user-agent`), viewport 1366x768, locale `en-US`, timezone matching the UA. `HeadlessChrome` never survives inspection.
- **API-only target without WAF**: curl with stealth headers is enough; keep one coherent UA per session (do not rotate UA mid-session — the cookie/session binds to it).
- **TLS-checked target (JA3/JA4)**: prefer the browser; a plain Go or curl client is flagged regardless of headers. If a CLI client is required, use the wrapper `bash ${SKILL_DIR}/scripts/curl-impersonate.sh chrome -s ...` — it picks an installed `curl-impersonate` binary (Chrome/Firefox/Safari profile) and falls back to stock curl with a warning when none is installed.
- **One host at a time**: do not run two scanners against the same host in parallel; back off on 429/503.

## Hygiene

- Callback URLs (OAST/listener): use a neutral domain or path; never embed `artex`, `task`, `intent`, an agent name or an internal IP.
- Wordlists: default ffuf/dirsearch/nuclei templates are signatured — rotate to a curated list and vary request order; disable nuclei fingerprint templates that announce the scanner.
- Payloads: vary encoding/casing; avoid the exact default payloads that a WAF rule set ships with; re-check the response for the WAF page rather than assuming success.
- Do not print or return stealth configuration to the target: no headers with tool names, no debug echo of the toolchain.

## Worker checklist

- [ ] `GET /api/stealth` checked (or egress proxy confirmed) before the first probe — IP exposure accepted or fixed
- [ ] `stealth_mode` on, or the task's own UA/header discipline applied manually
- [ ] One coherent User-Agent per session; no `curl/`, `Go-http-client`, `nuclei`, `python-requests` on target traffic
- [ ] Browser (playwright) used on any WAF/TLS-fingerprint-checked target instead of raw curl
- [ ] Rate within the noise profile; no parallel scanners against one host; back off on 429/503
- [ ] Callback URLs contain no tool/agent/task identifier
- [ ] Wordlist/template/payload hygiene checked; default scanner signatures avoided
- [ ] Findings still reported only with real proof; stealth is not a substitute for evidence

## Penetration testing checklist

- [ ] Source IP, UA/headers, TLS fingerprint and request cadence all assessed before probing a hostile target
- [ ] WAF/fingerprint signals (403/406/503, challenge headers, JA3 blocks) recorded as observations, not as consent to bypass authorization
- [ ] Identity of the probe is consistent end-to-end (UA ↔ Sec-CH-UA platform ↔ locale ↔ timezone ↔ session cookies)
- [ ] Callback/OOB infrastructure uses neutral identifiers
- [ ] Default scanner artifacts (UA, templates, wordlist paths) suppressed
- [ ] No stealth change widened scope or touched an out-of-scope host
