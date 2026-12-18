---
name: websocket
description: "WebSocket security testing: handshake auth/CSWSH, origin checking, message-level injection, authorization per message, and data exposure proof."
---

# WebSocket Security Testing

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
