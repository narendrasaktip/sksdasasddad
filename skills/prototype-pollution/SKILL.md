---
name: prototype-pollution
description: "Prototype pollution testing in JavaScript backends and browsers: JSON merge sinks, query-string parser quirks, client-side DOM pollution, gadgets to XSS/RCE, and proof."
---

# Prototype Pollution

Companion to `xss` and `deserialization`. Pollution is proven when a property is visible on a fresh object or a gadget fires — show the behavior change, not just the payload accepted.

## Phase 1: find merge sinks (server and client)

- JSON body merges, `Object.assign`/deep-merge, settings/theme/feature-flag endpoints, user profile updates
- Query-string parsing: `__proto__[x]=y`, `constructor[prototype][x]=y`, `__proto__.x=y`, `?__proto__[polluted]=yes`
- Any endpoint that accepts nested arbitrary objects and later reads defaults from `obj.x`

## Phase 2: detect pollution

- Send `{"__proto__":{"marker":"<unique>"}}` or constructor form; then request an endpoint returning a fresh object and check for `marker`
- Client side: test with the browser console/DOM after the input; look for reflected values in `innerHTML`, `location`, template rendering
- Server side: check whether default config/options values changed (`isAdmin`, `polluted`, `role`, `allow`)

## Phase 3: escalate to a gadget

- Common gadgets: HTML rendering (`innerHTML`), `document.location`, template options, `child_process` options (`shell`, `env`, `NODE_OPTIONS`), JSON body parser settings
- Prove the effect (XSS execution, authorization field changed, process spawn) — otherwise it is an inferred fact with the pollution observation only
- Avoid destructive gadget effects; use a benign marker where possible

## Worker checklist

- [ ] Baseline object behavior recorded before pollution
- [ ] `__proto__` and `constructor.prototype` forms both attempted
- [ ] Pollution confirmed by a fresh-object/marker read (not just response 200)
- [ ] Gadget escalated only within scope and with a benign proof where possible
- [ ] `report_finding` only after the pollution or gadget effect is observed

## Penetration testing checklist

- [ ] Server-side merge/query-parser sinks enumerated
- [ ] Client-side DOM pollution sinks checked in the browser
- [ ] Detection marker read back from a fresh object/endpoint
- [ ] Gadget chain identified (XSS, auth field, RCE option) where applicable
- [ ] Evidence carries payload, marker read-back, and effect response
