---
name: websocket
description: "WebSocket security testing: handshake auth/CSWSH, origin checking, message-level injection, authorization per message, and data exposure proof."
---

# WebSocket Security Testing

## Phase 0 — handshake blocked (403/401/426/502) bypass ladder

For a Socket.IO / Engine.IO feed whose endpoint you have not found yet, use
`skills/engineio-feed/SKILL.md` (`find_ws_feeds.py`) to discover it first.

A 403 on the upgrade is a transport-layer verdict, not proof the socket is dead.
Run the ladder once per host, stop at the first 200/101, and classify before trying more:

```bash
python3 skills/websocket/scripts/ws_handshake_probe.py \
  --ws-base https://ws.target.tld --origin https://target.tld \
  --cookies /workspace/cookies.json --out /workspace/ws_probe.json
```

What each ladder step is for:

1. **Origin/Referer** — browser sends `Origin: https://<site>` on the upgrade and on
   every Engine.IO polling POST. Missing/mismatched Origin is the most common app-level 403.
2. **Transport downgrade** — try Engine.IO polling (`https://ws.host/ws/?EIO=4&transport=polling`)
   before `wss://`. It rides ordinary HTTPS, so TLS/ALPN heuristics and HTTP/2 upgrades
   cannot reject it; the payload shape is identical. Also try `EIO=3` and `b64=1`.
3. **Path variants** — `/ws/`, `/ws`, `/socket.io/`, `/socket.io`, `/` — separate
   WAF/proxy rules per path are common on a dedicated `ws.` subdomain.
4. **Browser headers** — UA, `Accept-Language`, `Sec-WebSocket-Version: 13`, `Sec-WebSocket-Key`
   (for upgrade), `Cookie` (cf_clearance/session). A cloudflare 403 needs the clearance cookie
   from the **same egress IP and UA** — use `cloudflare-clearance` instead of header guessing.
5. **Same-host HTTP feed** — if the `ws.` subdomain is WAF-locked but the main site's
   SPA calls the socket, load the page in the shared browser and let the page open its own
   socket; read the frames from the browser context (the page already carries cookies/TLS).
6. **App-level vs edge** — cf-ray + "you have been blocked" → edge (change egress/clearance).
   Small JSON `{"error":...}` or a 403 with no CDN headers → app rule: read the error body
   for the expected origin/token/path instead of adding random headers.

A 403 from a *second* distinct variant means the host is edge-blocked for that egress:
record one fact (status, body length, cf-ray), stop, and route to `cloudflare-clearance`
or a different surface. Do not loop variants.

Companion to `api-security` and `idor-bola`. A finding requires a real message-level effect (unauthorized data, action, or connection) — a successful handshake alone is not proof.

## Phase 1: map the socket

- Find the upgrade endpoint (ws:// or wss:// URL, `?token=`/cookie auth), subprotocols and message formats (JSON, text, binary)
- Connect with a raw client script (python websockets / node ws) or the browser devtools; capture the handshake and the first messages
- Note per-message auth: does each message carry a user/room/order id? Is it authenticated per message or only at handshake?

## Phase 2: attacks

- **CSWSH**: cross-origin WebSocket hijack — connect from a page on an attacker origin using the victim's cookies (check Origin handling; a missing/echoed Origin check with cookie auth = finding)
- **Auth bypass**: connect without a token, with an expired token, or with a token for another role; replay a message on a fresh connection
- **IDOR/BOLA per message**: subscribe/send to another user's room/channel/order id; read the reply
- **Injection**: message fields reaching SQL/NoSQL/command/template sinks; stored XSS in messages rendered to other clients
- **Rate/authorization**: message-level actions an unauthenticated or lower-privilege role should not perform

## Phase 3: prove

- Capture the handshake (headers, status 101), the sent message and the received response showing unauthorized data/action
- For CSWSH record the Origin header used and the response messages; for BOLA record both user ids

## Worker checklist

- [ ] Handshake and first messages captured for the baseline
- [ ] Origin/CSWSH check tested with a foreign Origin and cookie auth
- [ ] Per-message auth and cross-user id tested (sent + received)
- [ ] Payloads bounded; no flooding or destructive messages
- [ ] `report_finding` only after a message-level effect is shown

## Penetration testing checklist

- [ ] Handshake auth variants (none/expired/other role) tested
- [ ] Origin validation tested (missing, null, arbitrary, subdomain)
- [ ] Per-message IDOR/room subscription tested
- [ ] Message content injection and stored XSS checked where rendered
- [ ] Evidence carries handshake, sent message and received response
