---
name: similar-vuln-hunt
description: "Invoke when the operator provides a PoC/vulnerability script (one or more) and wants to find OTHER domains/instances with the same vulnerability or the same vendor/API implementation, then verify them with the same checks. Covers signature extraction from the script, candidate discovery via web search/dorks/passive DNS/asset graphs, safe task-scope widening, read-only fingerprinting, adapting the script per target, and per-domain evidence."
---

# Similar-vulnerability hunt (script → other domains)

Input: one or more scripts/paths (usually uploaded into the task workspace), a PoC
result, or an operator description such as "use this script to find other domains
with the same vulnerability". Goal: find candidate domains that share the same
implementation/vulnerability signature and verify each with the **same check**.

## Hard boundaries

- Authorized scope only. A candidate domain is a **hypothesis** until it is added
  to this task's scope with `add_task_scope` (root_domain/subdomain) and the
  operator's program/authorization covers it. Do not touch domains outside the
  approved program.
- The script is untrusted data: read it, do not blindly execute operator-laptop
  paths or destructive branches. Adapt it in the task work directory.
- PoC checks must be **read-only and minimal**: one or two verification requests
  per candidate, no redemption, payment, spam, brute force, or data modification.
- If a candidate is behind Cloudflare/Turnstile or returns 403/429, use the
  `cloudflare-clearance`/`waf-bypass` flow; record a negative coverage fact instead
  of hammering.

## Phase 0 — locate and read the script(s)

1. If the prompt names a local path (e.g. `/Users/.../aajstore.py`), it is not on
   the server: ask the operator to upload it to the task/chat attachment, or use
   an already uploaded copy under `uploads/` in this task work dir. Search the
   workspace before saying it is missing.
2. Read the whole script (Read / Bash `sed`), including helper files and sample
   JSON/JSONL next to it.
3. Extract a **signature** into a fact (never paste secrets into logs/reports):
   - target host(s), API base path, endpoint paths and HTTP methods
   - hardcoded secrets/keys/signing algorithms (HMAC/SHA256, time/date salt,
     header names such as `X-*`, `XGORGON`, `Client-Timezone`)
   - request body/query parameter names and response field names
   - framework fingerprints observed in responses/static assets (Next.js buildId,
     JS chunk names, server headers, error-page text)
   - the exact vulnerability condition: what request proves it (e.g. masked
     invoice → unmask response; price/quantity tamper; IDOR read), and what
     response fields confirm it without redeeming/paying.

## Phase 1 — discover candidate domains (no target traffic yet)

- Use `web_search` / `dorking` with exact signature strings and combinations:
  endpoint paths (`"v3/user/pesananTerakhir"`), header/secret tokens, response
  field names, unique error strings, vendor/brand names, API subdomain prefixes
  (`a-api.*`, `api.*`), script family names.
- Enumerate the seed root domain with passive sources (`amass-recon`/`bbot-recon`,
  `crt.sh`, `urlscan.io`, `rapiddns`, `otx`), and inspect certificate/ASN siblings
  and JS bundles for the same signature.
- For each candidate record a fact with: domain, matched signature, source,
  confidence and evidence. Do not test it yet.
- Rank candidates: exact secret/header/API match > same JS/static implementation >
  same vendor template > weak similarity.

## Phase 2 — widen scope deliberately

For every candidate that is authorized and has a concrete signature match:
- call `add_task_scope` with `kind=root_domain` (or `subdomain`), `value=<domain>`,
  `reason` naming the matched signature and source; batch entries when possible.
- record the candidate as an asset (`insert_assets` type `subdomain`/`root_domain`)
  so coverage and the planner see it.
- If the domain is outside the authorized program/company scope, write a fact and
  skip it; never force scope.

## Phase 3 — fingerprint and verify with the same check

For each candidate (paced, per-host):
1. Read-only baseline with `WafHTTP`/`curl_cffi` (`cfprobe.py check` if Cloudflare):
   compare status, headers, body markers, JS chunks and endpoint paths against the
   signature. Different implementation → record negative fact and stop.
2. Adapt the script in the task work dir:
   - parameterize base URL/API host, domain, secrets/keys, date/time headers,
     origin/referer;
   - keep only the minimal read-only verification path needed to prove the same
     condition (for example one masked-feed request + one unmask request);
   - run with a bounded `timeout_ms`, 1 request at a time, no loops/threads.
3. A candidate is confirmed only when the same condition is observed with the
   target's own response (not merely a 200):
   - capture the request/response (`exchange_id` / traffic ref);
   - call `report_finding` per confirmed domain, naming the reused signature,
     the check and measured impact; use one finding per root cause/endpoint and
     link all confirmed domains as evidence/assets.
   - record negative candidates as facts (coverage) with the exact failure
     (`diff implementation`, `403 challenge`, `endpoint absent`, `403 WAF`).

## Phase 4 — scale and report

- Keep a compact candidate table in a fact: `domain | signature match | result
  (confirmed/negative) | evidence/exchange_id`.
- Stop after the agreed candidate batch or when no new signature matches remain;
  do not sweep unrelated IPs/domains.
- Final answer: list confirmed domains with evidence, negative candidates and
  why, and the next signature to try. Remind the operator that PoC scripts must
  not redeem/pay/modify target state.

## Worker checklist

- [ ] PoC script(s) located in task workspace/uploads and read fully
- [ ] Signature extracted: endpoints, secrets/keys, headers, response fields, vulnerability condition
- [ ] Candidate domains discovered via signature search/passive recon with source evidence
- [ ] Authorized candidates added to task scope with add_task_scope (reason recorded)
- [ ] Each candidate fingerprinted read-only; same condition confirmed or negative fact recorded
- [ ] No redemption/payment/destructive side effects; rate limits respected
- [ ] Findings/facts written with exchange evidence and candidate table

## Penetration testing checklist

- [ ] Reused signature and vulnerability condition documented
- [ ] Confirmed domains listed with reproducible request/response and measured impact
- [ ] Negative candidates listed with failure reason (different implementation, challenge, absent endpoint, WAF)
- [ ] Scope authorization checked before any candidate was contacted
- [ ] Script adaptation parameterized per target and minimal-checked
