---
name: race-conditions
description: "Race condition / concurrent request testing: detect time-of-check-to-time-of-use gaps (coupon, balance, voting, invite, rate limit, resource creation), single-packet / last-byte synchronization, and prove a duplicated side effect."
---

# Race Conditions

Companion to `business-logic`. A race is proven only when the side effect is duplicated or a check is bypassed in a way a sequential request cannot achieve — show the concurrent responses, not just fast timing.

## Phase 1: identify the TOCTOU surface

- **Value/limit endpoints**: coupon/voucher redeem, wallet/deposit/withdraw transfer, refund, invoice/payment callback replay, referral bonus, vote/like, invite accept, password-reset/OTP token reuse, promo quota
- **Creation/registration limits**: duplicate account, same email/username/phone, idempotency key reuse, file-upload quota, rate-limit bypass, stock allocation, seat booking, order confirmation/checkout, Steam-wallet/credit top-up
- **State-machine overlaps**: cancel vs confirm, pay vs refund, order create vs cancel, transfer A→B vs B→A, update-profile vs redeem, claim reward twice
- Any endpoint where the response differs when two requests overlap (200 + 200, 200 + 409, double debit, both `already_used` checks passing)
- Find TOCTOU hints from JS/API names (`confirm`, `verify`, `redeem`, `claim`, `transfer`, `withdraw`, `checkout`, `apply`, `validate`, `consume`, `book`, `reserve`) and from business-logic notes; baseline normal call first

## Burst script

```bash
python3 skills/race-conditions/scripts/race_burst.py --url https://target/api/orders/123/confirm \
  --method POST --body '{"action":"confirm"}' --n 12 --headers 'Cookie: session=...'
```
Fires N barrier-synchronized requests and prints each status/body excerpt (plus a status summary on stderr). Use it for fulfilment/confirm/coupon-redeem races; true single-packet HTTP/2 sync still needs the `RaceHTTP` tool or a raw-socket script below.

## Preferred worker tool: `RaceHTTP`

Do not fake a race with a sequential curl loop. When task traffic recording is on, use **`RaceHTTP`** (wire tool) — it validates scope, records every exchange with `exchange_id`, and releases all requests at one barrier.

```json
{
  "mode": "last_byte_h1",
  "single": {
    "method": "POST",
    "url": "https://target/api/orders/123/confirm",
    "headers": [{"name": "Cookie", "value": "session=..."}, {"name": "Content-Type", "value": "application/json"}],
    "body": "{\"action\":\"confirm\"}"
  },
  "count": 12
}
```

- `last_byte_h1`: 2..32 requests over TCP_NODELAY + TLS, final byte released together; requests may target **different endpoints** (e.g. simultaneous `POST /cancel` + `POST /confirm`).
- `h2_single_packet`: 2..32 HTTP/2 streams on one TLS/H2 connection; all requests must share one `scheme://host:port` and equal `timeout_ms`.
- Use `requests: [...]` instead of `single`/`count` when each attempt needs a different body/parameter (e.g. A→B and B→A transfers, N coupon codes, simultaneous register/confirm).
- Use `RawHTTP` for the **baseline single request** first; then `RaceHTTP` for the burst; then a normal `GET`/`RawHTTP` to read back the server-side state and capture the `exchange_id`s as evidence.
- `RaceHTTP` returns `status_distribution`, `header_signatures`, `time_window_ms`, `attempts[]` and `exchange_ids[]`; report the duplicated effect only when responses + read-back agree.

## Phase 2: build the synchronized burst

- **Preferred**: `RaceHTTP` `last_byte_h1` or `h2_single_packet` as above (records evidence automatically)
- Fallback only: `race_burst.py` barrier burst, or a raw-socket script for >32 attempts
- Target 10–50 parallel attempts; repeat the window at least 3 times — timing jitter makes one run inconclusive
- Measure the effect twice: responses (`status_distribution`/bodies) and the server-side state (balance, count, role, coupon used) read back afterwards
- For different actions, build a `requests` array that interleaves both calls instead of repeating only one side
- Avoid hammering unrelated endpoints: keep the burst scoped to the one TOCTOU window and respect the task's rate/noise constraints

## Phase 3: prove and record

- Show N>1 successes (e.g. 2/10 coupon redeems accepted, balance credited twice) with the concurrent requests and the read-back state
- Record the fact with count and payload; `report_finding` only when the duplicate effect is observed
- Prefer reversible values and your own test account; do not race real funds beyond the engagement's allowance

## Worker checklist

- [ ] Baseline single request recorded before the burst
- [ ] Synchronized parallel technique used (HTTP/2 single-packet or last-byte sync), not a sequential loop
- [ ] At least 3 runs; timing jitter reported with the attempts count
- [ ] Side effect verified by reading the server state after the burst
- [ ] Payloads bounded (10-50 parallel), one test account, reversible values
- [ ] `report_finding` only after the duplicated effect is shown

## Penetration testing checklist

- [ ] Value-moving and limit endpoints enumerated from the API surface
- [ ] Both HTTP/2 and HTTP/1.1 sync techniques attempted where applicable
- [ ] Effect verified end-to-end (state change, not just status 200)
- [ ] False-positive cause excluded (retry/idempotency/cache)
- [ ] Evidence carries the concurrent request timings, responses, and read-back
