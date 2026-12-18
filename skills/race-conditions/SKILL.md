---
name: race-conditions
description: "Race condition / concurrent request testing: detect time-of-check-to-time-of-use gaps (coupon, balance, voting, invite, rate limit, resource creation), single-packet / last-byte synchronization, and prove a duplicated side effect."
---

# Race Conditions

Companion to `business-logic`. A race is proven only when the side effect is duplicated or a check is bypassed in a way a sequential request cannot achieve — show the concurrent responses, not just fast timing.

## Phase 1: identify the TOCTOU surface

- Value/limit endpoints: coupon redeem, wallet transfer, referral bonus, vote, invite accept, password reset token reuse
- Creation/registration limits, idempotency keys, rate limits, stock allocation, seat booking
- Any endpoint where the response differs when two requests overlap (200 + 200, 200 + 409, double debit)

## Burst script

```bash
python3 skills/race-conditions/scripts/race_burst.py --url https://target/api/orders/123/confirm \
  --method POST --body '{"action":"confirm"}' --n 12 --headers 'Cookie: session=...'
```
Fires N barrier-synchronized requests and prints each status/body excerpt (plus a status summary on stderr). Use it for fulfilment/confirm/coupon-redeem races; true single-packet HTTP/2 sync still needs the raw-socket variant above.

## Phase 2: build the synchronized burst

- Single-packet attack (HTTP/2): batch N requests in one TCP write with last-byte synchronization; use the engine's raw socket or a script (do not rely on a loop of sequential curl calls)
- HTTP/1.1 last-byte sync: hold the final byte of M requests, then release together; keep the same connection or open M connections and align
- Target 10-50 parallel attempts; repeat the window at least 3 times — timing jitter makes one run inconclusive
- Measure the effect twice: responses, and the server-side state (balance, count, role, coupon used) read back afterwards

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
