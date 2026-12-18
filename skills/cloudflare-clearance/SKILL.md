---
name: cloudflare-clearance
description: "Invoke skill when a Cloudflare (or similar JS/Turnstile/bot) challenge blocks the engagement: detect the challenge type, drive the shared browser to obtain cf_clearance, export cookies from the browser context, and replay them from the same egress/UA with the adaptive HTTP client."
---

# Cloudflare / Anti-Bot Clearance

Companion to `waf-bypass` and `stealth`. Clearance is bound to the egress IP and User-Agent that earned it: harvest and reuse it from the **same** egress, not from a different worker/connection. A `200` on a challenge page is not a pass — check the body/status semantics in `cfprobe.py`.

## Phase 1: classify the block

```bash
python3 skills/waf-bypass/scripts/cfprobe.py check --url https://target/path
# pass → no challenge; challenge → JS/Turnstile; block → WAF rule
```

- Record `cf-ray`, `cf-mitigated`, `Server`, the challenge page markers, and the exact URL.
- If the fingerprint is the problem (`challenge`/`block` before any payload), use `curl_cffi`/`http_client.py` and the shared browser — never plain `curl`/`requests`.
- Check whether the block is per-URL (only `/login`), per-session, or per-IP.

## Phase 2: obtain clearance in the shared browser

- Open the target in the shared browser (playwright-cli / browser MCP) **through the task's egress proxy**, same task run.
- Navigate to the challenge page; if a Turnstile/CAPTCHA or OTP wall appears, call `ask_operator` with the exact URL/system and wait for the operator to solve it in the live browser.
- Do not try to automate captcha solving; the operator solves, the agent continues.
- Once cleared, export cookies from the browser context:

```javascript
// in the browser context (playwright)
const cookies = await context.cookies(['https://target']);
require('fs').writeFileSync('/workspace/cookies.json', JSON.stringify(cookies, null, 1));
```

- `harvest_clearance.js` in `skills/waf-bypass/scripts/` can be used as the template.
- Record which egress IP and UA earned the clearance; a clearance reused from a different IP/UA gets a fresh challenge.

## Phase 3: replay from the same egress/UA

```bash
python3 skills/waf-bypass/scripts/cfprobe.py replay --url https://target/path --cookies /workspace/cookies.json
python3 skills/stealth/scripts/http_client.py --url https://target/path \
  --cookie-jar /workspace/cookies.json --save-cookies --impersonate chrome
```

- Keep the same impersonation/UA as the browser that earned the clearance (desktop Chrome); cookie-bound headers must match.
- Use `http_client.py` for the probes (automatic Retry-After/403 backoff); if the clearance expires, re-run the browser step instead of hammering.
- If the IP rotates, the old clearance dies: pin egress (no rotation) for the clearance lifetime, or re-harvest per egress.

## Proof / reporting

- Show the request with the clearance cookie that reached the application (not the challenge page), and the response body proving application content.
- Do not report "Cloudflare bypassed" without application content; a cleared challenge is a prerequisite, not a finding.

## Worker checklist

- [ ] `cfprobe.py check` run first to classify pass/challenge/block
- [ ] Shared browser used for clearance; operator solved any captcha/OTP via ask_operator
- [ ] Cookie jar exported from the browser and reused from the same egress/UA
- [ ] Application response reached and recorded (not a challenge page)
- [ ] Clearance lifetime respected; re-harvest instead of hammering

## Penetration testing checklist

- [ ] Challenge type classified (TLS/JS/Turnstile/rate/WAF rule)
- [ ] Clearance cookie exported and replayed from matching IP/UA
- [ ] Per-URL/per-session/per-IP scope of the challenge determined
- [ ] Impact of the clearance measured (protected path reachable)
- [ ] Evidence carries clearance context, request and application response
