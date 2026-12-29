---
name: cloudflare-clearance
description: "Invoke skill when a Cloudflare (or similar JS/Turnstile/bot) challenge blocks the engagement: detect the challenge type, drive the shared browser to obtain cf_clearance, export cookies from the browser context, and replay them from the same egress/UA with the adaptive HTTP client."
---

# Cloudflare / Anti-Bot Clearance

Companion to `waf-bypass` and `stealth`. Clearance is bound to the egress IP and User-Agent that earned it: harvest and reuse it from the **same** egress, not from a different worker/connection. A `200` on a challenge page is not a pass — check the body/status semantics in `cfprobe.py`.

## Phase 0: egress health gate

- Before classifying the target or starting clearance, confirm the tunnel itself works. A `CONNECT tunnel failed, response 502/407/503/504` or `upstream proxy` error from WafHTTP/curl means the sandbox egress proxy failed and the request **never reached the target**.
- On that error: stop immediately; do not retry clearance, do not launch the browser, do not change payloads or blame Cloudflare/the target. Call `ask_operator` once with the exact proxy error so the operator can fix the global proxy/egress, then wait for the reply.

## Phase 1: classify the block

```bash
python3 skills/waf-bypass/scripts/cfprobe.py check --url https://target/path
# pass → no challenge; challenge → JS/Turnstile; block → WAF rule
```

- Record `cf-ray`, `cf-mitigated`, `Server`, the challenge page markers, and the exact URL.
- If the fingerprint is the problem (`challenge`/`block` before any payload), use `curl_cffi`/`http_client.py` and the shared browser — never plain `curl`/`requests`.
- Check whether the block is per-URL (only `/login`), per-session, or per-IP.

## Phase 2: obtain clearance (automate first)

- Try headless Chromium first — it is already in the worker image and needs no human:
  ```bash
  node /app/skills/waf-bypass/scripts/harvest_clearance.js <url> /workspace/cookies.json
  # page needing a console/JS query (e.g. in-page fetch with the cleared session):
  node /app/skills/waf-bypass/scripts/browser_exec.js --url <url> --js "fetch('/api/x').then(r=>r.text())" --jar /workspace/waf_cookies.json
  ```
  `browser_exec.js` merges browser cookies into the WafHTTP jar so later `WafHTTP`/`curl_cffi` calls reuse the clearance automatically. Also usable: `playwright-cli` or the browser MCP through the task's egress proxy.
- If the headless browser clears the JS challenge, continue without operator help. Never ask the operator to run a browser-console snippet or a fetch the worker can run itself.
- Only if an interactive Turnstile/CAPTCHA or OTP wall remains after the headless attempt, call `ask_operator` with the exact URL/system and wait for the operator to solve it in the live shared browser (playwright-cli / browser MCP).
- Once cleared, cookies live in the browser context / `/workspace/cookies.json` and the WafHTTP cookie jar (`waf_cookies.json`); reuse them from the same egress/UA.

## Phase 3: replay from the same egress/UA

- If an interactive Turnstile/human check remains, the operator can solve it in **Function → Browser** (shared browser), then click **Export cookies to task** with the task ID and host. The exported cookies (cf_clearance, __cf_bm, session) are merged into the worker's WafHTTP cookie jar automatically.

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
- [ ] Headless Chromium (`harvest_clearance.js` / `browser_exec.js`) tried before asking the operator
- [ ] Shared browser used for clearance; operator asked only for an interactive captcha/OTP the headless browser could not pass
- [ ] Cookie jar exported from the browser and reused from the same egress/UA
- [ ] Application response reached and recorded (not a challenge page)
- [ ] Clearance lifetime respected; re-harvest instead of hammering

## Penetration testing checklist

- [ ] Challenge type classified (TLS/JS/Turnstile/rate/WAF rule)
- [ ] Clearance cookie exported and replayed from matching IP/UA
- [ ] Per-URL/per-session/per-IP scope of the challenge determined
- [ ] Impact of the clearance measured (protected path reachable)
- [ ] Evidence carries clearance context, request and application response
