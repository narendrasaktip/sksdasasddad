---
name: client-side
description: "Client-side web testing: DOM XSS, postMessage handling, client-side auth/authorization logic, and sensitive data exposure in JavaScript bundles."
---

# Client-Side Testing

Companion to `xss` and `prototype-pollution`. A client-side finding needs an observable effect in the browser (script execution, message handling, data exposure) — reflected markup alone is not proof.

## Phase 1: map the client

- Fetch JS bundles and search for sources/sinks: `innerHTML`, `document.write`, `eval`, `location`, `postMessage`, `localStorage`, API base URLs, feature flags, hidden endpoints
- Note the origin trust boundary: which origins can message the page, which query/hash params are read, how auth tokens are stored

## Phase 2: attacks

- **DOM XSS**: trace `location.hash`/`search`/`postMessage`/`localStorage` into a sink; craft a URL or message that fires in a clean browser
- **postMessage**: send messages from a foreign origin with/without `targetOrigin` checks; look for token/action handlers lacking origin validation
- **Client-side auth**: role/permission checks done only in JS (route guards, hidden buttons) — call the backing API directly with a lower-privilege account
- **Data exposure**: tokens, internal URLs, API keys, stack traces in bundles/source maps; cached/stored responses with PII
- **CORS/credentials**: cross-origin reads that return `Access-Control-Allow-Origin` with credentials where not intended (only report when it chains into data exposure)

## Phase 3: prove

- Browser PoC (URL or message) with the effect observed (dialog/console/beacon), or a screenshot of the exposed data
- For client-side auth, show the API accepting the forbidden action despite the UI hiding it

## Worker checklist

- [ ] JS bundles downloaded and grepped for sinks/secrets before probing
- [ ] DOM XSS PoC verified in a real browser context
- [ ] postMessage handlers tested with a foreign origin
- [ ] Client-side checks bypassed with a direct API call
- [ ] `report_finding` only after an observable browser effect or exposed data

## Penetration testing checklist

- [ ] Sources/sinks for DOM XSS enumerated from the bundle
- [ ] postMessage origin validation and handlers tested
- [ ] Client-side authorization bypassed at the API
- [ ] Sensitive data/tokens/source maps checked in bundles
- [ ] Evidence carries payload URL/message and the observed effect
