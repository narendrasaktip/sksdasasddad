---
name: credential-breach
description: "Invoke when an authorized engagement needs breach/leak exposure checks for target domains, email addresses, usernames, or credentials. Covers breach-notification APIs (HIBP, LeakCheck/DeHashed/IntelX when configured), public leak/paste/repo dorks, safe validation, and evidence rules. Never perform credential stuffing against third-party services."
---

# Credential breach / leak exposure

Passive-first workflow for authorized targets. A breach hit is **third-party intel**, not a finding: prove a live target impact with target-bound evidence before reporting.

## Boundaries

- Check only subjects inside the engagement scope (target domains, authorized employees/test accounts, tenant identifiers).
- Do not test recovered credentials against unrelated services or accounts; do not perform credential stuffing.
- Never paste or log raw passwords, full tokens, cookies, or API keys. Redact to the minimum (e.g. last 4 chars) in facts/reports.
- Use `save_task_credential` only for test accounts you created yourself; do not store leaked secrets in the graph.
- Public breach/paste/repo sources may be searched; respect the program's passive rules and rate limits.

## Phase 1: scope and source map

1. Identify target identifiers from the task: root domains, subdomains, email patterns, usernames, API keys/hashes already observed in scope.
2. Check availability:
   - `web_search` for public indexed leaks, paste sites, GitHub/GitLab/Bitbucket dorks, forum posts, and breach notices.
   - `haveibeenpwned.com` (HIBP) breach-account API if `HIBP_API_KEY` is set in System Settings → Skill API keys (injected into Bash env); if the variable is empty/unset, skip HIBP and use public lookup only.
   - LeakCheck / DeHashed / IntelX / BreachDirectory / Constella / SpyCloud when the operator configured credentials/MCP.
   - GitHub/GitLab code search for `domain`, `api_key`, `password`, `.env`, `BEGIN PRIVATE KEY` in scoped repos.
   - `crt.sh` / RDAP / WHOIS for domain history and ownership correlation (third-party intel).
3. Prefer metadata lookups: breach name/date/data classes and account presence; do not retrieve or display plaintext password dumps.

## Phase 2: run checks safely

- Use `web_search` with narrow queries: `"target.com" breach`, `"@target.com" password`, `site:pastebin.com "target.com"`, `site:github.com "target.com" password`.
- If an API tool/MCP is configured, query one identifier per call and record only returned breach names, dates, and data classes.
- If a hit includes a secret, immediately redact it; keep only a fingerprint/hash or last-4 in notes.
- Do not brute-force or spray any recovered credential. Only a controlled, authorized login test against the in-scope target may confirm impact.

## Phase 3: validate and record

- Record passive hits as `record_fact` with `source=third_party_intel` and confidence `inferred`, citing source URL/date and the exact breach name.
- A live credential reuse on the authorized target: capture the request/response with the recording proxy, bind with `bind_finding_traffic`, then report only after a confirmed login or access result. Never include the password in the report.
- If the result is a false positive or only a metadata hit, record a negative fact with the tested source/query.

## Worker checklist

- [ ] Only in-scope identifiers queried
- [ ] Passive sources first; rate-limited, no credential stuffing
- [ ] No raw secrets in facts, reports, or logs
- [ ] Every hit recorded with source/date and confidence
- [ ] Live impact confirmed against target before `report_finding`

## Penetration testing checklist

- [ ] Domain/email/username/identifier scope mapped
- [ ] Breach-notification and leak-aggregator sources checked where configured
- [ ] Public paste/repo/cloud dorks covered
- [ ] Hits validated or explicitly marked third-party intel
- [ ] Evidence includes source, breach metadata and, for a finding, live target response
