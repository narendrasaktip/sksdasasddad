---
name: recent-cve
description: "Invoke skill when a newly published CVE (0-day/1-day, e.g. fresh Node.js/Express or PHP/Laravel CVE) must be triaged and exploited: exact version fingerprint, advisory/PoC lookup, patch-diff root cause, payload adaptation, WAF-aware probing, live trigger proof."
---

# Recent CVE / N-day Rapid Triage

Companion to `exploit-db`, `patch-diff`, `codeaudit`, `waf-bypass`, `stealth`, and the class skill for the vulnerability (e.g. `command-injection`, `deserialization`, `prototype-pollution`, `ssti`, `file-upload`, `lfi-traversal`, `sqli`, `ssrf`, `http-smuggling`).

A recent CVE is a **lead, not a finding**: the target must be confirmed on the affected version/build **and** the trigger must be exercised live with reproducible evidence. Version-match-only claims are inferred facts.

## Phase 1: exact version / build fingerprint

- HTTP: `Server`, `X-Powered-By` (`PHP/8.x`, `Express`), `X-AspNet-Version`, error pages (Laravel debug, Express stack trace), `/.git`, `/composer.json`, `/composer.lock`, `/package.json`, `/package-lock.json`, source maps, `/vendor/`, `/_next/static/*`, `robots.txt`, `/CHANGELOG`.
- Node.js targets: `X-Powered-By: Express`, `package.json`/`package-lock.json` exposure, `/_next/static/chunks/*` build ids, GraphQL errors, default 404 bodies; framework/plugin versions from JS bundles.
- PHP targets: `X-Powered-By: PHP/x.y`, `phpinfo()`/debug pages, `composer.lock` (exact package versions), Laravel `/_ignition/health-check`, `phpunit` eval-stdin, `vendor/` paths.
- Do not skip `nuclei -u URL -t /opt/nuclei-templates/http/technologies/` and `httpx -tech-detect` / `whatweb` as secondary checks, but the authoritative proof is a direct version/behaviour observation recorded in a fact.
- Record the exact version constraint from the advisory (e.g. `>= 8.1.0 < 8.1.32`), not just the product name.

## Phase 2: advisory → root cause

1. `cve_intel` the CVE id(s) first: KEV (exploited in the wild, ransomware, due date), EPSS score and NVD CVSS/description rank which candidate to try first — intel is a lead, not proof. Then `web_search` the exact CVE id + product + version: NVD/GHSA, vendor changelog, fixed-release diff, public PoC/writeup; cite URL.
2. `exploit-db`: `searchsploit --cve <CVE>` / `--id <EDB>`; read the exploit source and check preconditions against the observed version.
3. `metasploit`: `searchsploit` module → `use`/`check`/`options`; never `run` blind.
4. `patch-diff` (vendor fix available): diff fixed vs vulnerable source/build, find the added check/guard; infer the bug class and minimum trigger.
5. `codeaudit` (source/binary): locate the sink (`eval`, `require`, `unserialize`, `include`, `spawn`, template render, parser) and the injected input path.
6. If no public PoC: derive the trigger from the patch (input format, length, encoding, method/path), write a **minimal reproducer** first (crash/read/echo), then escalate to the impact the goal needs.

## Phase 3: adapt and trigger

- Use `http_client.py` (`--impersonate chrome`) or `cfprobe.py` for WAF/TLS targets; body/headers/encoding exactly as the advisory requires; respect `ratelimit_probe.py` pacing.
- Walk the bypass ladder from the class skill (encoding, alternative syntax, content-type/method, parameter pollution) only after the baseline request reaches the vulnerable code path.
- Node.js: check `prototype-pollution`, `ssti` (EJS/Pug/Handlebars), `command-injection` (child_process), `ssrf`, `deserialization`, `path traversal`, HTTP request smuggling; try both JSON and form bodies and query-string bracket forms.
- PHP: check `command-injection` (CGI argument injection, e.g. `-d auto_prepend_file`, `?%ADd+allow_url_include%3d1`), `file-upload`, `lfi-traversal` (php://filter / wrappers), `deserialization` (unserialize/Phar), `ssti`, `sql`/`sqli`.
- Verify the **live effect** (command output, file read, status/data change). A 500 or a known-version banner is not a finding.
- Custom nuclei template: if the advisory gives a deterministic fingerprint (version + response marker), write a small template and run it; do not rely only on the preinstalled `/opt/nuclei-templates` (may predate today's CVE).

## Phase 4: prove and record

- Bind exact request/response traffic (`traffic_search` → `traffic_get` → report_finding traffic_refs) and fill `reproduction` (entry_point, prerequisites, steps with verbatim request/response); our resolver auto-links steps to recorded exchanges.
- If the exploit postcondition is a shell/foothold: record_capability held with proving finding/fact/traffic ref.
- Do not report a version-only match; if the trigger cannot be reached, record an inferred fact with the known block (WAF, missing route, auth).

## Worker checklist

- [ ] Exact version/build observed and matched against the advisory range
- [ ] Advisory/PoC source read (URL cited); preconditions checked against observed version
- [ ] Patch/root-cause analysed (`patch-diff`/`codeaudit`) when no public PoC works
- [ ] Trigger exercised live, output/read-back proves the effect
- [ ] Bypass ladder walked only after baseline reaches the vulnerable code path
- [ ] `report_finding` only after live proof; traffic/reproduction bound

## Penetration testing checklist

- [ ] Fingerprint covers framework/package versions, not just product banner
- [ ] Advisory range vs observed version documented with source
- [ ] Minimal reproducer first, then impact escalation within scope
- [ ] Class-specific bypasses tried (encoding, content-type, parser quirks)
- [ ] Post-exploitation foothold recorded as capability with proof
- [ ] Evidence carries request, response, version evidence and PoC basis
