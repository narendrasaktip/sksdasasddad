---
name: firewall-cve
description: "Invoke when a WAF/CDN/edge firewall is fingerprinted: WAF payload bypass is the mandatory default path; optional firewall-device scanning and CVE exploitation require explicit human approval via ask_operator first. Covers fingerprinting the device, vendor/product CVE lookup (web_search/exploit-db/metasploit/nuclei), and live trigger proof."
---

# Firewall / WAF Testing: Bypass First, CVE Exploit Only With Approval

Companion to `waf-bypass`, `cloudflare-clearance`, `recent-cve`, `exploit-db`, `metasploit` and `dorking`.

Two paths from one fingerprint:

- **A. Bypass (mandatory/default, no approval gate beyond scope):** defeat the WAF rule/challenge and reach the application — always attempt this; it is the core deliverable for the engagement.
- **B. Firewall device scan / CVE exploit (optional, requires explicit human approval):** fingerprint the appliance, search its CVEs, and trigger an exploit only after `ask_operator` approves. Active device scanning (panel probing beyond passive WAF fingerprint, port scan, nuclei CVE template run against the device, version-enumeration login/nuclei probe) also needs approval, not just the exploit trigger.

Do not stall the engagement on the approval: if approval is denied or unavailable, continue with path A (bypass).

## Approval matrix

| Action | Approval needed? |
|---|---|
| Read response headers / block page / `wafw00f` / passive `GET` to the site being tested, classify WAF vs challenge vs rule | No — part of normal bypass fingerprint |
| Payload bypass ladder (`waf-bypass`), TLS impersonation (`http_client.py`/`cfprobe.py`), clearance/clearance harvesting, origin discovery/cert-SAN lookup | No — default bypass path (stay in task scope/rate budget) |
| `searchsploit` / `web_search` / `nuclei` template lookup for the device CVE (passive knowledge lookup) | No |
| **Active firewall-device scan**: device-specific panel probing beyond passive banner/header, `nuclei -t cves/` against the device, port/version scan of the appliance (`nmap`, management port discovery), login attempts on the appliance | **Yes — ask_operator first** |
| **CVE exploit trigger**: auth bypass request, RCE payload, path traversal read, DoS/probe that changes state, VPN/admin login attempt | **Yes — ask_operator; one approval per exploit action** |

Before any active device scan or exploit:
1. Assemble a short brief: device vendor/model/version, CVE + advisory URL, version-range match, what the scan/exploit will run (one copy-pasteable command/URL), expected effect, reversibility, blast radius (shared production edge may lock out admins or drop traffic).
2. Call `ask_operator` with that brief and wait for an explicit **approved** reply. One action per request; do not batch.
3. Denied / timed out / no operator: **do not scan or exploit**. Record an inferred fact (device/version/CVE lead, blocked on operator approval) and continue path A bypass.
4. After approval: run the minimal trigger first (read-only proof where possible: auth-bypass read, `id`/`hostname` output), record the approval reply + exact request/response in evidence, stop at the first proof, and report the approval basis in the finding ("executed-live with operator approval").
5. Do not repeat an approved exploit without a fresh approval if the first attempt had side effects; never run destructive appliance actions.

## Phase 1: lightweight fingerprint for bypass (always)

Classify what is in front of the app — not just the vendor name:

- `wafw00f -a URL`, `curl -sI`, block-page template/error code, cookies (`FORTIWAFSID`, `BIGipServer*`, `TS01*`, `XSRF-TOKEN`?), headers (`cf-ray`, `cf-mitigated`, `x-sucuri-id`, `x-iinfo`, `x-akamai-*`, `x-fw-*`, `X-WA-Info`, `Server`).
- Three-layer split (see `waf-bypass`): TLS/HTTP2 fingerprint block → `cfprobe.py`/`http_client.py`; JS/Turnstile challenge → `cloudflare-clearance`/`captcha-challenge`; payload rule block → payload bypass ladder.
- Keep the exact version/banner evidence in a fact only when it is visible from passive response headers/HTML (no active device scan without approval).

## Phase 2: device-specific surfaces (active probing needs approval)

Passive knowledge of common fingerprints (paths below are what to check **after approval**, or when you already see the device from a normal app response):

| Vendor / product family | Fingerprint signals / management surfaces | Typical CVE class (validate exact version + advisory) |
|---|---|---|
| **Fortinet FortiGate (FortiOS)** | `/remote/login`, `/remote/fgt_lang?lang=`, `/sslvpn/`, `FORTIWAFSID`, `FortiGate` login title | SSL-VPN pre-auth RCE/auth bypass, path traversal, admin session flaws |
| **FortiWeb** | `/login`, `/login?redir=`, `FortiWeb` banner | management auth bypass / pre-auth RCE |
| **FortiProxy / FortiManager / FortiAnalyzer / FortiMail / FortiSandbox / FortiAuthenticator / FortiNAC** | `/login`, `/p/`, `/api/v1/`, vendor portal titles | appliance auth bypass / RCE / deserialization / admin API flaws |
| **F5 BIG-IP (LTM/APM/ASM/AFM/VCMP), F5 Distributed Cloud** | `/tmui/`, `/mgmt/tm/util/bash`, `BIGipServer*`, `X-WA-Info`, `TS*` cookies | TMUI/icontrol RCE, config/credential leak, HTTP/2 DoS, APM auth bypass |
| **Citrix NetScaler ADC / Gateway / VPX** | `/vpn/index.html`, `/logon/LogonPoint/`, `/gw/`, `NSC_*` cookies | path traversal, session token leak, auth bypass, VPN portal RCE |
| **Palo Alto PAN-OS / GlobalProtect / Prisma / Expedition** | `/global-protect/login.esp`, `PAN-OS` banner, `/php/`, Expedition login | GlobalProtect cmd injection, auth bypass, Expedition config takeover |
| **Check Point Quantum Security Gateway / Management / Mobile Access / Harmony** | `/login`, `/cgi-bin/`, `CheckPoint` headers, VPN portal | info disclosure/auth bypass, VPN portal flaws, management API bugs |
| **Cisco ASA / FTD / Firepower Management Center / AnyConnect / WebVPN** | `/webvpn/`, `/+CSCOE+/`, `/admin/` (ASDM), `/api/fmc_config` | WebVPN pre-auth RCE/DoS, auth bypass, FMC API auth bypass |
| **SonicWall SonicOS / NSa / NSsp / Global Management** | `/auth.html`, `/cgi-bin/welcome`, `SonicWall` title | SSL-VPN auth bypass, pre-auth RCE, management portal flaws |
| **Sophos XG / UTM / Firewall / Central** | `/webconsole/`, `/userportal/`, `Sophos` banner | portal pre-auth RCE/auth bypass, firewall rule bypass |
| **pfSense / OPNsense** | `/`, `/login`, `/diag_backup.php`, `/xmlrpc.php` | auth bypass, command injection in UI/package, config leak |
| **Juniper SRX / J-Web / vSRX / Junos Space** | J-Web login banner, `/`, `/cgi-bin/` | J-Web auth/command injection, appliance info disclosure |
| **Barracuda CloudGen Firewall / ESG / WAF / Load Balancer** | Barracuda login, `/cgi-mod/`, `/`, `barra` cookies | ESG auth bypass/RCE, CloudGen portal flaws, WAF rule bypass |
| **WatchGuard Firebox / Fireware / Dimension** | `/`, `/auth/`, `WatchGuard` banner | management portal auth bypass/RCE, VPN flaws |
| **Radware AppWall / DefensePro / Alteon** | `X-RDWR-*`, Radware block page, portal | appliance auth bypass / management API flaws |
| **A10 Thunder CFW / ADC, Array Networks AG/vAPV, Kemp/LoadMaster (Progress)** | `/`, `THUNDER`/`Array`/`Kemp` headers | management auth bypass/RCE, load-balancer config leak |
| **Sangfor NGAF / aCloud, Hillstone SG-6000, Huawei USG/Eudemon, Zyxel ZyWALL, D-Link/Netgear/Ubiquiti/MikroTik devices** | vendor login pages, default management ports, `Server`/`WWW-Authenticate` banners | pre-auth RCE/auth bypass/CVE in admin UI, default credentials |
| **Imperva SecureSphere / Cloud WAF, Sucuri, Akamai Kona/App&API, Cloudflare WAF/Bot, AWS WAF/Shield, Azure WAF/Front Door, Google Cloud Armor, Fastly, Zscaler ZIA/ZPA** | CDN edge headers (`cf-ray`, `x-iinfo`, `x-akamai-*`, `x-sucuri-id`, `x-cdn`, `via`), challenge/block page | cloud edge has no host version to exploit — WAF-rule bypass / clearance / origin discovery; do not chase random Cloudflare CVEs |
| **Software WAF/reverse proxy: ModSecurity/CRS, nginx/Plus, OpenResty, Envoy/Istio, Kong, HAProxy, Traefik, Varnish, Apache mod_security** | `Server`, error pages, CRS error ID, `X-Powered-By` | CRS version rule bypass, path normalization/request smuggling, admin API flaws — usually no device CVE |

## Phase 3: CVE lookup (passive; allowed without approval)

1. `web_search` exact product+version+CVE/advisory: NVD/GHSA, vendor PSIRT (Fortinet PSIRT, F5 K-articles, Citrix, Palo Alto, Cisco, SonicWall, Sophos, Check Point, Juniper, Barracuda, WatchGuard...), public writeups. Cite URL.
2. `exploit-db`: `searchsploit --id "<product> <version>"` / `searchsploit --cve <CVE>`; `metasploit` `use ...; check` (not `run` until approved).
3. `nuclei -u URL -t /opt/nuclei-templates/cves/` is an **active device scan — only after approval**; passive template lookup in the local directory is fine.
4. Map exact version range → applicability (pre-auth vs post-auth, model, management port reachable). Version match alone is an inferred fact; only a live trigger is a finding.

## Phase 3A: CVE exploit path (only after approval)

- Approval gate as above; one action per `ask_operator`.
- Common high-yield classes: FortiGate SSL-VPN pre-auth RCE/auth bypass/path traversal; FortiWeb management auth bypass/RCE; F5 TMUI/icontrol RCE/config leak; Citrix ADC traversal/auth bypass; Palo Alto GlobalProtect cmd injection; Check Point auth bypass; Cisco ASA/WebVPN pre-auth; SonicWall SonicOS auth bypass; Sophos XG portal; pfSense/OPNsense UI cmd injection.
- Minimal proof first (`id`/`hostname`/read config), record approval reply + request/response, bind traffic/reproduction, `record_capability` if a foothold/credential is gained.
- No destructive appliance action (no reboot, no config write, no service restart).

## Phase 3B: bypass path (mandatory default)

- Fall back to `waf-bypass`: classify the block (TLS/HTTP2 fingerprint vs JS challenge vs rule vs rate), use `http_client.py` / `cfprobe.py` / `cloudflare-clearance`.
- Origin discovery (`crt.sh`, candidate subdomains, `--resolve`, alternate ports) often removes the device — separate finding from the WAF bypass.
- Payload ladder + encoding + clearance; stay inside task scope and rate budget; one host at a time.

## Evidence / reporting

- Fingerprint evidence (header/body/version line + source), CVE id + advisory URL + version-range match, approval reply if any, and the live trigger output or bypass request/response.
- Distinguish: "WAF detected" (note), "version matches CVE" (inferred fact), "triggered live with operator approval" (finding). Never merge device CVE with an application finding without separate evidence.

## Worker checklist

- [ ] **Bypass path attempted first / continuously** (payload/clearance/origin) — does not wait for approval
- [ ] Passive fingerprint (headers/block page/wafw00f) done; device+version recorded when visible
- [ ] If active device scan or exploit is wanted: `ask_operator` approval obtained first; denial/timeout recorded as fact and bypass continued
- [ ] CVE lookup via `web_search` + `searchsploit`/`metasploit`; advisory URL cited; version-range/applicability checked
- [ ] Exploit trigger minimal, after approval, approval reply + request/response in evidence
- [ ] Traffic + reproduction bound; capability recorded if foothold
- [ ] No destructive appliance action

## Penetration testing checklist

- [ ] WAF/CDN classified and bypass path completed (payload ladder, clearance, origin)
- [ ] Device product/version fingerprint documented with evidence
- [ ] Optional device scan/exploit gated by explicit operator approval (one action per approval)
- [ ] CVE mapped with fixed-range comparison and vendor advisory source
- [ ] Pre-auth vs post-auth path identified; minimal-impact trigger tried first after approval
- [ ] Impact measured; evidence carries request/response, approval reply and fingerprint
