---
name: masked-oracle-unmask
description: "Invoke when a public feed, review list, or receipt shows a masked identifier (ORDER*****AB12, VGxxxxxxxxxxxx065, TRX2*******E41H) while the detail endpoint needs the full value: find a comparison oracle (filter + total count) and recover hidden segments with binary/k-ary search instead of brute force."
---

# Masked identifier recovery via comparison oracle

Public feeds and receipts routinely mask order/invoice/tracking numbers while leaking a structural hint (prefix, suffix, timestamps). The full value is usually recoverable **without brute force** when any list endpoint accepts a comparison filter on the field and reports a total count. That endpoint is an oracle: `count(value > guess)` tells you which side of the guess the real value sits on, so you can recover it a segment at a time.

## Boundaries

- Reading a masked identifier from a public feed is passive recon; recovering it chains into the detail endpoint. Keep the proof inside the approved scope and record both the oracle queries and the recovered value as evidence.
- Pace the oracle. Dozens of queries per identifier is normal; thousands per second is a denial-of-service risk and gets the egress IP blocked (403/429 or an HTML wall instead of JSON).
- Never redeem, consume, or mutate a recovered code. A recovered voucher is evidence; redeeming it destroys the proof and is out of bounds unless explicitly authorized.
- A comparison oracle only sees rows present in its list table. If the identifier's row does not exist there yet (e.g. a review that has not been posted), no oracle query can find it — record that and stop, do not hammer.

## Phase 1: read the mask structure

- Collect one or two full identifiers from your own order/receipt page (`/invoice/{id}`) to learn the exact alphabet and length: e.g. `VGO` + `YYYYMMDD` + 14 hex, or `ORDER` + unix epoch + 3-char suffix.
- Compare a masked feed row against a full id: which positions leak? Common patterns: fixed prefix + 7-12 `x`/`*` + last 3-4 chars.
- Derive invariants: the date prefix often equals the order's local date from `createdAt`; the visible suffix pins the tail; the remaining middle is a fixed-width hex/decimal segment.

## Phase 2: hunt the oracle

Look for list endpoints whose response carries a total count (`pagination.totalRows`, `total`, `count`) and that accept a `filter`/`where` parameter. Probe operator syntax against a known full id (keep the row constraint if the endpoint needs one):

```bash
# exact equality should return count 1
curl -s ".../review?filter=reviews.id:83837,reviews.invoice_number:VGO20261221291A7E134E165C&limit=1"
# greater-than one char below the known value -> count 1; one above -> count 0
curl -s ".../review?filter=reviews.id:83837,reviews.invoice_number:>VGO20261221291A7E134E165B&limit=1"
curl -s ".../review?filter=reviews.id:83837,reviews.invoice_number:>VGO20261221291A7E134E165D&limit=1"
```

If the API base or extra headers are unknown, read them from the SPA: `/__ENV.js` (or the bundle's env object) gives the backend base URL, and the frontend request interceptor reveals required headers. A WAF that returns a 403 HTML page for a request missing a header (e.g. `X-Device-Id`, `X-Language`) looks like an IP block but is just a rejected request — copy the headers the browser really sends before concluding the host is locked down.

## Phase 3: search, not brute force

- **Numeric alignment**: pick a segment that changes lexicographically (fixed-width hex/decimal is numeric). Binary search the whole hidden numeric range; the visible suffix stays constant.
- **K-ary parallel**: send `k-1` cut-point probes per round in parallel (e.g. `k = 4` → 4 probes, 2 rounds per hex char instead of 4). 44 hidden bits takes ~30 rounds at 4-10 rps, seconds not minutes.
- **Semantics differ at the edges**: with a shorter prefix than the candidate, `target > guess` holds for `target >= guess`; with equal-length full strings it is strict `target > guess`. Derive the cut rules from a known id before searching; wrong rules silently converge to the neighbour character.
- **Verify by equality**: when the search narrows to one candidate, assert `count(== candidate) == 1`; otherwise report verify-fail and re-check the date prefix / suffix before reporting anything.

## Phase 4: dereference the oracle separately

- A detail endpoint (`GET /order/{full_id}`) usually returns the voucher/code without auth once the id is known; the list/filter endpoint and the detail endpoint are different trust boundaries — record both.
- Some sites genuinely lack a comparison oracle: the check endpoint is boolean exact-match only and the masked feed drops the middle. Then the identifier is **not** recoverable by this path — record that negative fact and move on.

## Worker checklist

- [ ] Mask structure compared against one full id (prefix/suffix/length/alphabet) and invariants recorded
- [ ] Oracle endpoint found with a count field and a `>` / equality filter; probed with a known value to confirm 1/0 behaviour
- [ ] Search is binary/k-ary with a stated oracle and round budget, not a linear brute-force loop
- [ ] Final candidate verified by exact-equality count == 1 before reporting
- [ ] Request rate paced (< ~10 rps per host), 403/429 handled with backoff, no burst retry loop
- [ ] Detail endpoint called only after verification; no redemption/mutation of recovered codes
- [ ] Negative result recorded when no comparison oracle exists (masked feed + exact-match-only check endpoint)

## Penetration testing checklist

- [ ] Mask leak positions mapped (prefix, suffix, date prefix from `createdAt`)
- [ ] List endpoint `filter`/`where` operators tested for ordering semantics (`>`, `<`, `=`, `>=`)
- [ ] WAF-required headers (e.g. `X-Device-Id`, `X-Language`, `Origin`) discovered from the SPA JS interceptor, not guessed
- [ ] Parallelism bounded (global semaphore) and per-host pacing measured before scaling
- [ ] Recovery time, request count, and verification result recorded in the finding evidence
- [ ] Limitation documented: oracle requires the row to exist in the list table (e.g. a posted review), else unrecoverable
