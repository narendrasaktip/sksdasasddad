---
name: dorking
description: "Search-engine dorking / OSINT recon: Google/Bing/GitHub dorking for exposed files, credentials, admin panels, APIs, and indexed secrets of the target; passive, no direct target contact."
---

# Dorking / Search-Engine Recon

Companion to `api-recon` and `exposed-config`. Dorking is passive: it finds what the search index already exposes. A finding needs the live URL/indexed content validated before reporting (indexed secrets are still third-party intel until confirmed).

## Phase 1: build the dork set from the scope

- Domain: `site:example.com`, `site:*.example.com`, `inurl:example.com`, `related:example.com`
- Exposed paths: `site:example.com (ext:env OR ext:bak OR ext:sql OR ext:zip OR ext:log OR ext:old)`
- Admin/login: `site:example.com inurl:(admin OR login OR dashboard OR panel OR wp-admin)`, `intitle:"index of"`, `inurl:phpmyadmin`
- Secrets: `site:example.com ("api_key" OR "password" OR "secret" OR "token" OR "BEGIN PRIVATE KEY")`, `site:example.com "x-api-key"`
- APIs/docs: `site:example.com (inurl:swagger OR inurl:api-docs OR inurl:graphql OR inurl:.json)`
- GitHub/GitLab: `"example.com" (password OR api_key OR token)`, repo/org search, `extension:env` filename search
- Cloud: `site:amazonaws.com "example"` / `site:storage.googleapis.com example`

## Phase 2: run (passive only)

- Use `web_search` tool or the engine's own query; keep queries few and targeted (one or two per hypothesis)
- For GitHub/HIBP/Shodan-like sources: only use public search/dork endpoints; respect the program's passive rules
- Record each result URL + snippet; do not fetch aggressively (no full-site crawl)

## Phase 3: validate and report

- Confirm each hit against the live target (bounded fetch) before calling it a finding; if it is only an index snippet, record as a `third_party_intel` fact
- Turn validated exposures into a finding with reproduction (URL + response); hand other leads to the planner as facts

## Worker checklist

- [ ] Dork set built from scope domains and paths before querying
- [ ] Passive sources only; no direct probing of out-of-scope hosts
- [ ] Each hit validated with a bounded fetch before reporting
- [ ] Unvalidated hits recorded as third_party_intel facts
- [ ] `report_finding` only after the live exposure is confirmed

## Penetration testing checklist

- [ ] Domain, exposed-file, login/admin, secret, API/doc and repo dorks run
- [ ] GitHub/GitLab and cloud-bucket dorks covered
- [ ] Results validated live; false positives removed
- [ ] Impact classified (credential, private data, admin panel)
- [ ] Evidence carries dork query, result URL and live response
