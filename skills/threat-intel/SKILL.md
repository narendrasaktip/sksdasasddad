---
name: threat-intel
description: "Invoke when an authorized engagement needs threat-intelligence enrichment for an IOC, IP, domain, URL, hash, certificate, CVE, or exposed credential. Use configured OSINT/threat-intel sources and web_search, preserve source provenance, and treat all external intel as third-party intel rather than proof."
---

# Threat intelligence / IOC enrichment

Use threat intelligence to prioritize and contextualize authorized testing. Intel is **third-party intel**, never a finding by itself.

## Boundaries

- Enrich only IOCs and assets observed in scope or explicitly authorized for the engagement.
- Do not upload sensitive target data, customer data, or secrets to public TI services; submit only hashes/domains/IPs/URLs allowed by the program.
- Never treat a reputation score, CVE match, or feed hit as proof of exploitability; verify on the target with a live, scoped test.
- Respect API rate limits and attribution/licensing of each feed.

## Workflow

1. **Normalize IOCs**
   - Classify: IPv4/IPv6, domain, URL, file hash (MD5/SHA1/SHA256), certificate, email, ASN, CVE, or credential/breach indicator.
   - Defang/redact in notes when required; keep the raw value only in the tool call/evidence.
2. **Check configured sources** (whichever are available):
   - `web_search` for public reports, vendor advisories, abuse notices, and indexed leaks.
   - VirusTotal, AbuseIPDB, GreyNoise, Shodan/Censys, AlienVault OTX, URLhaus, MalwareBazaar, and CIRCL when configured. Keys set in System Settings → Skill API keys arrive as Bash env vars: `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `GREYNOISE_API_KEY`, `SHODAN_API_KEY`, `CENSYS_API_ID` + `CENSYS_API_SECRET`, `OTX_API_KEY`, `ABUSECH_AUTH_KEY` (URLhaus/MalwareBazaar). MCP connections may also provide them. An empty/unset variable means that source is not used — skip it, do not guess a key.
   - NVD / CISA KEV / vendor security advisories for CVE and patch context; `crt.sh`/RDAP for certificate/domain history; GitHub Advisories and Exploit-DB for public PoC context.
   - `traffic_search`/`traffic_get` for target-observed requests and responses; `node_detail` for prior facts.
3. **Correlate**
   - Map each result to source URL/feed, lookup time, and confidence.
   - Compare indicators across sources; a single weak score is not a conclusion.
   - Look for asset linkage: same IP/ASN, certificate, domain family, hash, or CVE associated with an in-scope asset.
4. **Record and use**
   - Use `record_fact` with `source=third_party_intel` and `confidence=inferred`; include the exact indicator, source, date, and what it suggests.
   - Convert intel into a concrete scoped probe or hypothesis, not a vulnerability claim.
   - If a live test confirms impact, capture and bind target traffic with `bind_finding_traffic`; then report a finding with evidence.
   - If intel is stale, contradicted, or unverifiable, record a negative fact and move on.

## Worker checklist

- [ ] IOC normalized and classified
- [ ] Only configured/available sources queried, rate-limited
- [ ] Source URL/date + indicator recorded with every hit
- [ ] Intel framed as inference/third-party intel, not finding proof
- [ ] Next action is a scoped validation probe or explicit dismissal

## Penetration testing checklist

- [ ] IP/ASN/geo/reputation checked where available
- [ ] Domain/certificate/subdomain history correlated
- [ ] URL/hash/file reputation checked where available
- [ ] CVE/KEV/advisory/proof-of-concept context checked
- [ ] Breach/credential exposure correlated with in-scope accounts
- [ ] All conclusions carry provenance and confidence
