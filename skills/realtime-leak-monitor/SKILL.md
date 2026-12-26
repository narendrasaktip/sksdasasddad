---
name: realtime-leak-monitor
description: "Invoke when a target exposes a live order/invoice/review feed or push channel (WebSocket, Engine.IO polling, SSE, unauthenticated listing with no pagination cap) and the proof requires observing new records as they appear. Covers polling vs socket choice, diff state design, rate/ban safety, dedupe and hand-off of codes to the operator without redeeming them."
---

# Realtime leak monitor

The vulnerability is that an observer sees **new** records live; the artifact is
a monitor that proves new rows keep arriving without touching them. Build it
only after the one-shot read is already proven by a captured request.

## 1. Pick the transport from evidence

- **Push channel**: look in the JS bundle for socket endpoints (`io(`, `/ws`,
  `ws://`, socket.io path, SockJS). Engine.IO v4 polling works over plain HTTPS:
  `GET /ws/?EIO=4&transport=polling` → open, then poll the returned sid.
- **Polled listing**: an unauthenticated list with no pagination cap
  (`page=1&limit=100`, `meta.totalItems` large) is a sufficient oracle; a push
  channel just lowers latency and ban exposure.

Prefer the transport that already returned data without a challenge. Do not
build a browser automation harness for a feed that answers plain HTTP.

If the socket handshake returns 403/401/426, run the bypass ladder in
`skills/websocket/SKILL.md` Phase 0 (`ws_handshake_probe.py`) before concluding the
feed is closed: Origin/Referer, Engine.IO polling before `wss://`, path variants,
clearance cookie from the same egress. To find the feed endpoint from a site you
have not mapped yet, use `skills/engineio-feed/SKILL.md`
(`find_ws_feeds.py --url <site>`).

## 2. State + diff design

- State keyed by the stable record id: `{id: {seen_epoch, status, code_present, sig}}`.
- Emit only **transitions**: new record, status → paid with a real code,
  code filled later (async fulfilment). Do not set "paid" when the code is still
  a placeholder (e.g. `. Ref: <invoiceId>`) — retry next cycle.
- Ignore `Expired`/`Refunded` as paid; delete terminal states from state to
  bound growth.
- Atomic state write (`os.replace`) so a crash never corrupts the baseline.
- Chain to the unmasking lookup only when the record's visible mask + a
  deterministic id format makes the full id derivable; otherwise record the
  record itself.

## 3. Pacing and ban safety

- One request per host at a time per lane; per-lane backoff
  `min(300, 5 * 2^fails)` on failure, no retry storm.
- Treat the first 403/429 as a lane-level stop: classify (app ban / CDN /
  throttle) via body length, `cf-ray`, cookies, record a fact, back off the lane
  and tell the operator. Never shorten the interval to "catch" an order.
- Keep the monitor read-only. Reading a voucher is evidence; redeeming it
  destroys the proof and is out of scope unless the operator explicitly owns the
  order.

## 4. Hand-off to the operator

- Write every event to an append-only JSONL next to the script, and expose a
  compact notification (header, order id, product, amount, contact, code) —
  never the buyer's full PII unless the finding needs it.
- Message buttons (copy code, redeem link) belong to the operator's own account,
  not the monitor's.
- Keep credentials (bot tokens, session cookies) in environment variables or the
  secret store; never in the script body.

## Worker checklist

1. Captured request that proves the feed (bound to the finding).
2. Monitor script + state file path + cadence + backoff.
3. At least one observed transition (new → paid → code) with timestamps.
4. Measured count: records observed, codes observed, interval, denied requests
   if any.

## Penetration testing checklist

- [ ] Transport justified by evidence (push channel or polled list), not preference
- [ ] State file + atomic write; restart does not re-emit old records
- [ ] Placeholder codes are never reported as fulfilled; terminal states excluded
- [ ] First 403/429 stops the lane, classified and recorded
- [ ] No redemption of any observed code; evidence only
- [ ] Transition evidence carries timestamps and the observed record ids
