---
name: javascript-analysis
description: "Invoke when the target is a JS/SPA app or a finding lives in client JavaScript: recover bundles/source maps, rebuild the API + signing contract (interceptors, HMAC/key derivation, price/status fields, hidden params), trace client-trusted values and crypto from JS to a live server acceptance, and report what the bundle proves."
---

# JavaScript Analysis (bundle → server-trust findings)

Companion to `api-recon` (bundle harvesting lives there), `client-side`, `crypto-secret`, `payment-gateway`, `business-logic`, `codeaudit`. Use this skill when the **goal answer is inside the JS**: hidden endpoints/params, request signing, client-computed price/status/role values, hardcoded keys, GraphQL/WebSocket contracts, or source maps.

Rule: a JS literal is **a lead**, not a finding. Proof is the server accepting a request you built from what the JS told you (or the browser performing the effect), with traffic bound on `report_finding`.

## Phase 1 — recover the code

Reuse an existing api-recon OUTDIR when present (`OUTDIR/js`, `OUTDIR/srcmap`); otherwise harvest first using the shared scripts (paths are outside the working dir — copy before use):

```bash
OUTDIR=/app/data/tasks/<task>/i<intent>/js
python3 /app/skills/api-recon/scripts/harvest_static.py <BASE_URL> $OUTDIR
cp /app/skills/api-recon/scripts/js_deep.py $OUTDIR/js_deep.py
python3 $OUTDIR/js_deep.py $OUTDIR/js $OUTDIR --base <BASE_URL>
```

- **Source maps first**: `//# sourceMappingURL=` / inline base64 / `<chunk>.map`. Recovered `sourcesContent` is the highest-value result — read recovered source, not minified chunks. Check `/app/*.map`, `*.js.map`, `/_next/static/*`, worker/service-worker bundles, and lazy chunk manifests (webpack `u()`/`__webpack_require__.u`, Vite/Rollup manifests).
- **Chunk graph**: download every chunk referenced by the runtime manifest, not only `<script src>` in HTML; a finding often sits in a lazy chunk loaded only on the checkout/payment page.
- **Deobfuscate**: string-array unpack + `\xNN`/`\uNNNN` unescape (`js_deep.py` does both); then re-grep plaintext endpoints/keys.
- Record what resolved: bundle URLs, chunk paths, source-map URL/status, recovered file count as facts (cite the exact URL).
- **Structured contract**: after `js_deep.py`, run the contract extractor so the surface/signing/secrets are machine-readable instead of raw greps:
  ```bash
  python3 /app/skills/javascript-analysis/scripts/js_contract.py $OUTDIR/js --base <BASE_URL> --out /workspace/js_contract.json
  ```
  It reports endpoints (normalized), signing/header/crypto hints, classified secret candidates (`candidate_secret` vs `public_by_design` — Firebase/Stripe publishable keys etc.), WebSocket/GraphQL/storage keys and dependency hints. JS literals are leads: verify live before reporting.

## Phase 2 — rebuild the contract from code

If recovered source exists, read it directly; otherwise grep minified chunks with the dialect patterns:

- **HTTP calls**: `fetch(`, `axios.`, `XMLHttpRequest`, `.open("POST"`, `$http`, `apollo`/`graphql`, `useQuery`, `trpc`; extract method + path + every body/query field. Endpoints harvested without JS context (`api_static.txt`) are candidates — confirm method/params here.
- **Interceptors / signing**: request interceptor patterns (`interceptors.request`, `beforeSend`, `transformRequest`), functions around headers like `X-Sign`, `X-Token`, `sign`, `auth`, `timestamp`, `nonce`, `hash`, `encrypt`. Recover the **exact canonical input** (field order, separators, lowercase, JSON stringify shape, timestamp unit) and where the secret/key comes from (literal, config endpoint, `window.__CONFIG__`, runtime response, derived hash).
- **Crypto**: locate `CryptoJS.*`, `createCipheriv`, `AES.encrypt/decrypt`, `sm2`/`sm4`, `subtle.deriveKey`, `atob/btoa`; read mode, padding, IV, key source from the same call site, then forge locally (see `crypto-secret`, `api-recon` Phase 1d).
- **State machine / money fields**: search price/amount/total/quantity/discount/coupon/voucher/status/paid/payment/order/invoice fields in requests and response mappers. Note which values the client computes vs server echoes; client-computed values the server trusts are the prime `business-logic`/`payment-gateway` target.
- **Hidden surface**: admin/debug/feature-flag routes, role checks done only in JS (menu/route guard), hidden params and array fields (mass assignment), GraphQL queries/mutations, WebSocket URLs/channels (`ws://`, `wss://`, `socket.io`, `subscribe(`), storage keys (`localStorage`, `sessionStorage`, `IndexedDB`), postMessage handlers.
- **Dependencies**: source-map paths like `webpack:///./node_modules/<pkg>/...` or exposed `package.json` give exact versions → run `cve_intel` and `web-stack-cve` against them.

## Phase 3 — trust-boundary audit

For every recovered client-computed value, answer: *does the server re-validate it?*

1. Price/quantity/discount/status/paid flag computed or trusted client-side → mutate it and observe server acceptance.
2. Signature/key/IV/token derivation in JS → re-sign the tampered request (recompute canonical input; test unit consistency with a second sample).
3. Client-only authorization (role flag, route guard, hidden button) → call the backing API directly as a lower role.
4. IDs exposed/derived in JS (sequential, timestamp, hash of public input) → forge another object's ID and check ownership enforcement.
5. Hardcoded server key / config endpoint leaking key → confirm by use (library keys like recaptcha/turnstile site keys are public by design — not findings).
6. Client-side validation of fields the server later renders (stored XSS/HTML) or executes (`eval`/`Function`) → prove in browser context (`client-side`).

## Phase 4 — prove live

- Trace runtime when static is not enough: copy `/app/skills/api-recon/scripts/preload.js` or `runtime_harvest.js` and hook requests/functions in the shared browser (`playwright-cli`), or intercept in DevTools; capture the real request the app sends as baseline. For a console-style JS query/fetch in the logged-in page context use `node /app/skills/waf-bypass/scripts/browser_exec.js --url <url> --js "fetch('/api/x').then(r=>r.text())"` (headless Chromium, cookies merged into the WafHTTP jar) — automate this yourself; do not ask the operator to run console snippets.
- **Quality gate / diminishing returns**: stop the static JS loop after two passes that add no new endpoint, signing hint or candidate secret. Prioritise hypotheses that can be proven live this intent; record unproven JS leads as inferred facts with the `js_contract.json` path and file:line.
- Build the forged/tampered request in Python/curl from the recovered logic; run baseline then variant, diff status/body/state; never touch third-party orders/payments, keep mutations to your own objects.
- Bind the actual exchanges (`traffic_search` → `traffic_get` → `report_finding` traffic_refs/reproduction) and cite the bundle URL + recovered file:line as the JS basis. If the bundle is the only evidence and no live effect was obtained → `record_fact` inferred, not a finding.

## Worker checklist

- [ ] Bundles + lazy chunks + source maps recovered (or absence recorded) and cited
- [ ] `js_contract.py` report written: endpoints/signing/secrets classified and reviewed
- [ ] Recovered source read (not only minified greps) where a source map exists
- [ ] API contract rebuilt: method/path/params/headers/signing canonical input
- [ ] Client-computed values (price/status/role/id) traced to server acceptance or rejection
- [ ] Crypto/key/IV recovered and forged token verified against a live sample
- [ ] Dependency versions mapped to CVEs where source-map paths expose them
- [ ] Live proof obtained and traffic bound; JS literal alone recorded as inferred fact

## Penetration testing checklist

- [ ] Entry + lazy chunks enumerated; source maps checked (inline/sibling/header)
- [ ] Interceptors/signing/crypto call sites identified with mode/IV/key source
- [ ] Hidden endpoints, params, GraphQL/WebSocket channels, feature flags extracted
- [ ] Client-side authorization bypassed at the API
- [ ] Client-trusted money/state fields mutated and observed
- [ ] Evidence carries bundle URL, recovered file:line, baseline vs forged request/response
