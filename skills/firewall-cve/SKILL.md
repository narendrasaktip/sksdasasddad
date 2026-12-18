---
name: firewall-cve
description: "Invoke when a WAF/CDN/edge firewall (Cloudflare, FortiGate/FortiWeb, F5 BIG-IP, Citrix ADC, Check Point, Palo Alto, pfSense, etc.) is fingerprinted: identify product+version, search its CVEs/advisories, test the applicable exploit path (bypass only when no CVE). Covers device discovery, version fingerprint, CVE lookup via web_search/exploit-db/metasploit/nuclei, and live trigger proof."
---

# Firewall / WAF CVE Hunting

Companion to `waf-bypass`, `recent-cve`, `exploit-db`, `metasploit` and `dorking`. One fingerprint can yield two paths: **(A) CVE exploit** of the firewall device itself, or **(B) WAF payload bypass** when no exploitable CVE applies. Decide from the fingerprint which path is real — do not run payload mutations against a device with a public pre-auth RCE and ignore the CVE, and do not chase arbitrary CVEs on a CDN edge that exposes no versioned panel.

## Phase 1: fingerprint the device (not just "Cloudflare")

- `wafw00f`, `nuclei -u URL -t /opt/nuclei-templates/http/technologies/`, `whatweb`, `frameworks`; read `Server`, `cf-ray`, `x-sucuri-id`, `x-akamai-*`, `x-iinfo`, `x-fw-*`, cookies (`FORTIWAFSID`, `BIGipServer`, `wwwedge`, `TS01*`), block-page template and error code.
- Probe device-specific management surfaces (paths are harmless GET/HEAD fingerprinting; a state-changing or auth-bypass probe is an exploit step and needs the approval gate below):

| Product / family | Fingerprint paths / signals | Typical CVE/exploit class (validate exact version+advisory) |
|---|---|---|
| FortiGate (FortiOS) | `/login`, `/remote/login`, `/remote/fgt_lang?lang=`, `/sslvpn/`, `FORTIWAFSID` | SSL-VPN pre-auth RCE / auth bypass, path traversal in web UI |
| FortiWeb | `/login`, `/login?redir=`, `FortiWeb` banner | management auth bypass / pre-auth RCE |
| FortiProxy / FortiManager / FortiAnalyzer / FortiMail | `/login`, `/p/`, management port | appliance auth bypass / RCE / deserialization |
| F5 BIG-IP (LTM/APM/ASM) | `/tmui/`, `/mgmt/tm/util/bash`, `BIGipServer*`, `X-WA-Info` | TMUI/icontrol RCE, config/credential leak, HTTP/2 DoS |
| Citrix ADC / NetScaler | `/vpn/index.html`, `/logon/LogonPoint/`, `/gw/` | path traversal, session token leak, auth bypass |
| Palo Alto PAN-OS / GlobalProtect | `/global-protect/login.esp`, `PAN-OS` banner | GlobalProtect cmd injection, auth bypass; Expedition appliance |
| Check Point Quantum / Security Gateway | `/login`, `/cgi-bin/`, `CheckPoint` header | info disclosure/auth bypass, VPN portal flaws |
| Cisco ASA / FTD / AnyConnect | `/webvpn/`, `/+CSCOE+/`, ASDM `/admin/` | WebVPN pre-auth RCE/DoS, auth bypass |
| SonicWall SonicOS | `/auth.html`, `/cgi-bin/welcome`, `SonicWall` | SSL-VPN auth bypass / pre-auth RCE |
| Sophos XG / Firewall | `/webconsole/`, `/userportal/`, `Sophos` | pre-auth RCE/auth bypass in portal |
| pfSense / OPNsense | `/`, `/login`, `/diag_backup.php` | auth bypass, command injection in package/UI |
| Juniper SRX / J-Web | `/`, J-Web login banner | J-Web auth/command injection |
| Barracuda (CloudGen/ESG) | `/`, Barracuda login, `/cgi-mod/` | ESG auth bypass/RCE, CloudGen portal flaws |
| WatchGuard Firebox | `/`, `/auth/` | management portal auth bypass/RCE |
| WAF software: ModSecurity/CRS, nginx/Plus, HAProxy, Traefik | `Server`, `X-Powered-By`, error pages | rule bypass (CRS version), request smuggling, path normalization — usually no device CVE |
| CDN/cloud edges: Cloudflare, Akamai, AWS WAF, Imperva/Incapsula, Sucuri | `cf-ray`, `x-akamai-*`, `x-iinfo`, `x-sucuri-id` | no host version to exploit: WAF-rule bypass / origin discovery / clearance (`waf-bypass`, `cloudflare-clearance`); Cloudflare edge "CVE" is not a host RCE target |

- Get exact version/banner from HTML/JS/headers/TLS cert; record it in a fact with the source line.
- A version banner is only a lead: confirm the device model + version range in the vendor PSIRT/advisory before calling a CVE applicable.

## Phase 2: CVE lookup (once product + version known)

1. `web_search` exact product + version + CVE/advisory: NVD/GHSA, vendor PSIRT (Fortinet PSIRT, F5 K-articles, Citrix advisories), public writeups. Cite URL.
2. `exploit-db`: `searchsploit --id "<product> <version>"` / `searchsploit --cve <CVE>`; `metasploit` module check (`use ...; check`).
3. `nuclei -u URL -t /opt/nuclei-templates/cves/` (or write a small template for the version/response marker if the preinstalled set predates it).
4. Map version range → applicability (pre-auth vs post-auth, appliance model, reachable management port). A version match alone is inferred; only the live trigger is a finding.

## Human approval gate (REQUIRED before any exploit attempt)

Fingerprinting, version checks, `wafw00f`, `searchsploit`, `nuclei` version templates, `web_search` and read-only `GET/HEAD` are allowed. **Any CVE exploit trigger — auth bypass request, RCE payload, path traversal read, DoS/probe that changes state, VPN/admin login attempt — requires explicit operator approval first** (an appliance bug can drop the customer's edge, lock out admins or brick management).

Before triggering:
1. Assemble a short brief for the operator: device (vendor/model/version), CVE + advisory URL, affected version range match, exploit path/preconditions, expected effect and reversibility, blast radius (this device may be shared production), the single test command/URL you will run.
2. Call `ask_operator` with that brief + the one copy-pasteable check command; wait for an explicit **approved** reply. Do not batch multiple exploits into one request.
3. If approval is denied, times out, or no operator is available: do **not** run the exploit. Record an inferred fact (device+version+CVE match, blocked on operator approval) and continue with the read-only `waf-bypass` path.
4. After approval, run the **minimal** trigger first (read-only proof where possible: auth-bypass read, `id`/`hostname` output), record the approval reply + exact request/response in evidence, and stop at the first proof.
5. State the approval basis in `report_finding` (executed-live with operator approval) and never re-run without a new approval if the first attempt had side effects.

## Phase 3A: CVE exploit path (device reachable, operator approved)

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
- [ ] **Operator approval obtained via ask_operator before any exploit trigger; denial/timeout recorded as fact**
- [ ] Minimal-impact trigger run after approval; approval reply + request/response in evidence
- [ ] Live trigger proof captured; fallback to `waf-bypass` if no exploitable CVE or approval denied
- [ ] Traffic + reproduction bound; capability recorded if foothold

## Penetration testing checklist

- [ ] Fingerprint covers WAF/CDN AND any exposed appliance management surface
- [ ] CVE mapping documented with fixed-range comparison and source
- [ ] Pre-auth vs post-auth path identified; minimal-impact trigger tried first
- [ ] Human approval gate (`ask_operator`) satisfied for every exploit attempt; refusal respected
- [ ] Bypass path (origin discovery, encoding, clearance) tried only after CVE branch ruled out
- [ ] No destructive appliance action; scope/ports respected
- [ ] Evidence carries fingerprint, CVE/advisory, request/response and impact measurement
