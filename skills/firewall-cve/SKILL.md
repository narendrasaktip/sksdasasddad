---
name: firewall-cve
description: "Invoke when a WAF/CDN/edge firewall (Cloudflare, FortiGate/FortiWeb, F5 BIG-IP, Citrix ADC, Check Point, Palo Alto, pfSense, etc.) is fingerprinted: identify product+version, search its CVEs/advisories, test the applicable exploit path (bypass only when no CVE). Covers device discovery, version fingerprint, CVE lookup via web_search/exploit-db/metasploit/nuclei, and live trigger proof."
---

# Firewall / WAF CVE Hunting

Companion to `waf-bypass`, `recent-cve`, `exploit-db`, `metasploit` and `dorking`. One fingerprint can yield two paths: **(A) CVE exploit** of the firewall device itself, or **(B) WAF payload bypass** when no exploitable CVE applies. Decide from the fingerprint which path is real — do not run payload mutations against a device with a public pre-auth RCE and ignore the CVE, and do not chase arbitrary CVEs on a CDN edge that exposes no versioned panel.

## Phase 1: fingerprint the device (not just "Cloudflare")

- `wafw00f`, `nuclei -u URL -t /opt/nuclei-templates/http/technologies/`, `whatweb`, `frameworks`; read `Server`, `cf-ray`, `x-sucuri-id`, `x-akamai-*`, `x-iinfo`, `x-fw-*`, cookies (`FORTIWAFSID`, `BIGipServer`, `wwwedge`, `TS01*`), block-page template and error code.
- Probe device-specific management surfaces:
  - FortiGate: `/login`, `/remote/login`, `/remote/fgt_lang?lang=`, SSL VPN portal `/sslvpn/`; FortiWeb: `/login`, `/login?redir=`; look for `FORTIWAFSID`, `FortiWeb` banner.
  - F5 BIG-IP: `/tmui/`, `/mgmt/tm/util/bash`, `X-WA-Info`; Citrix ADC: `/vpn/index.html`, `/logon/LogonPoint/`; Palo Alto: `/global-protect/login.esp`; Check Point: `/cgi-bin/`, `/login`.
  - Cloudflare: `cf-ray`, `cf-mitigated`, `/cdn-cgi/*`; Cloudflare's edge is not a versioned host appliance — its "CVE" path is usually a WAF-rule bypass, not an edge RCE. Do not burn budget searching random Cloudflare CVEs; check for **exposed origin/third-party services** on the same scope instead.
- Get the exact version/banner from HTML/JS/headers/TLS cert; record it in a fact with the source line.

## Phase 2: CVE lookup (once product + version known)

1. `web_search` exact product + version + CVE/advisory: NVD/GHSA, vendor PSIRT (Fortinet PSIRT, F5 K-articles, Citrix advisories), public writeups. Cite URL.
2. `exploit-db`: `searchsploit --id "<product> <version>"` / `searchsploit --cve <CVE>`; `metasploit` module check (`use ...; check`).
3. `nuclei -u URL -t /opt/nuclei-templates/cves/` (or write a small template for the version/response marker if the preinstalled set predates it).
4. Map version range → applicability (pre-auth vs post-auth, appliance model, reachable management port). A version match alone is inferred; only the live trigger is a finding.

## Phase 3A: CVE exploit path (device reachable)

- Prefer the minimal read/proof trigger (auth bypass → read config/admin page; RCE → `id`/`hostname` only first).
- Common high-yield classes to check per vendor: FortiGate SSL-VPN pre-auth RCE / auth bypass, path traversal in web UI; FortiWeb auth bypass/RCE on management UI; F5 BIG-IP TMUI/icontrol RCE and config leak; Citrix ADC path traversal / auth bypass; Palo Alto GlobalProtect command injection; pfSense/OPNsense known auth/exec CVEs.
- Respect scope: management interface, SSL-VPN portal and appliance APIs are separate surfaces; do not restart/crash the appliance. If the exploit writes to config or creates a session, record the object id and cleanup path.
- Proof: request + response showing auth bypass/admin data or command output; bind traffic + `reproduction`; `record_capability` if a foothold/credential is gained.

## Phase 3B: no applicable CVE → bypass path

- Fall back to `waf-bypass` (classify block: TLS/JS challenge vs rule vs rate) and `cloudflare-clearance` for clearance; use `http_client.py` / `cfprobe.py`.
- Origin discovery (`crt.sh`, subdomain candidates, `--resolve`, alternate ports) often removes the device entirely — that is a separate finding from the WAF bypass.
- Stay inside the engagement's rate budget; a WAF ban costs more than a slow run.

## Evidence / reporting

- Fingerprint evidence (header/body/version line + source), CVE id + advisory URL + version range match, and the live trigger output or bypass request/response.
- Distinguish: "WAF detected" (note), "version matches CVE" (inferred fact), "triggered live" (finding). Never merge device CVE with application finding without separate evidence.

## Worker checklist

- [ ] Device product AND version fingerprinted (not just generic "WAF")
- [ ] Device-specific panel/paths probed; version recorded with evidence
- [ ] `web_search` exact product+version advisory/CVE; source URL cited
- [ ] `searchsploit` / `metasploit` / `nuclei` checked for the CVE
- [ ] Applicability (version range, preconditions, port) verified against the observed device
- [ ] Live trigger proof captured; fallback to `waf-bypass` if no exploitable CVE
- [ ] Traffic + reproduction bound; capability recorded if foothold

## Penetration testing checklist

- [ ] Fingerprint covers WAF/CDN AND any exposed appliance management surface
- [ ] CVE mapping documented with fixed-range comparison and source
- [ ] Pre-auth vs post-auth path identified; minimal-impact trigger tried first
- [ ] Bypass path (origin discovery, encoding, clearance) tried only after CVE branch ruled out
- [ ] No destructive appliance action; scope/ports respected
- [ ] Evidence carries fingerprint, CVE/advisory, request/response and impact measurement
