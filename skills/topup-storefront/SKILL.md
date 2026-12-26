---
name: topup-storefront
description: "Invoke on Indonesian digital-goods top-up / voucher storefronts (Steam Wallet, Google Play, ML diamonds, pulsa, PPOB) or any order-code shop where the payment is a human transfer and the defect is an oracle or a leak. Covers the proven order of attack: existence oracle, invoice/order-code bearer lookup, list-vs-detail parity, LIKE wildcard and pagination probes, signed-request error-body leaks, render (HTML/PDF) vs API parity, quantity/price tampering with read-back proof, ban-surface triage, and remediation-drift rechecks."
---

# Top-up storefront playbook

Companion to `payment-gateway` (order-mediated branch) and `business-logic`.
Field-tested order that produced findings on aajstore.id, gamestoreindonesia.com
and botakstore: follow it top to bottom, record one fact per settled question.

## 1. Map the payment path first

```bash
# who fulfills? (Vocagame, Digiflazz, Duitku, Tripay…) — header + JS bundle
curl -s https://target/api/... -D- -o /dev/null | grep -iE 'server|via|x-powered-by'
grep -rhoaE '(vocagame|digiflazz|duitku|tripay|tokopay|midtrans|xendit)' recon/js/*.js | sort | uniq -c
```

Stores with no callback (human approves a transfer) give you **no** signature to
forge — spend zero turns on webhook laddering there. The leak surface is the
order graph.

## 2. Order-code oracles (highest yield)

- **Existence oracle**: login/register error text differs for "not found" vs
  "wrong password". Enumerates staff/owner without auth.
- **Bearer object by code**: `GET /api/v1/transactions/{code}/status` (no
  cookie) returning `sn`/voucher/payment status = one code, one object, no
  owner check. Try both `paid` and `expired` codes; a filled `sn` is the proof.
- **Invoice existence**: `GET /cek-transaksi?invoice=X` → redirect = exists,
  200 "not found" = does not exist. Use to verify, not to brute force: check
  the format (`BTK`+YYMMDD+6 alnum) and stop if the space is too large.
- **Session-keyed vs parameter-keyed**: send `user_id`, `email`, `invoice`,
  `id`, `phone`, `q` one at a time and diff the returned set. Identical set =
  session-keyed, IDOR is dead here; say so as a coverage fact and move on.

## 3. Parity checks (repeatedly productive)

| Pair | What to compare |
|---|---|
| list vs detail | `/order/history` often masks less than `/order/{id}` (and the reverse) |
| HTML/PDF render vs API | voucher may be stripped from HTML but still in PDF body or vice versa |
| public feed vs lookup | mask visible in feed (`ORDER…3G`) + deterministic ID format = derivable ID |

Deterministic IDs (`ORDER` + WIB epoch + 3-char suffix) derivable from a feed
allow an anonymous unmasking chain. Record both the feed query and the lookup
request as evidence.

## 4. Parameter probes (cheap, one request each)

For every lookup string parameter, probe: `%`, `_`, `[]`, duplicate key,
`page=50000&limit=10`.

- `%` returning the whole table is a **LIKE wildcard injection** — it is not
  SQLi. Report it as its own class when it leaks other users' rows or vouchers.
- `page=50000&limit=10` returning 200 with rows and no cap = unbounded dump.
- `phoneNumber[]=x` 400 / duplicated `HPP` 500 signals parameter-bound parsing.

## 5. Signed requests

Read the **raw error body** of every 401/403 before writing a ladder. Developers
leak the signing blueprint in the message: formula, `string_to_sign` example,
`expected_signature`, `sign_key_preview`. An unauthenticated `/create-signature`
oracle, a placeholder literal API key, or a static per-command signature
(`md5(user+apiKey+cmd)`) collapses the whole signature class.

## 6. Price / quantity tampering

- Send the quantity/amount fields the UI does not send (`jumlah`, `qty`,
  `discount`, `adminFee`), then **read back the persisted invoice through a
  different endpoint** and compare arithmetic (`total = price + fee − discount`).
  An echoed total proves nothing; the persisted `harga_layanan` vs `total_bayar`
  mismatch is the finding.
- Inflated quantity billed at single-unit price = PoC only. Never pay, never
  obtain the goods; state that in the finding.
- Supplier/broker plane (B2B): read routes (balance, price list, audit trail)
  prove bypass for free. A write route spends the merchant's real deposit — one
  lowest-SKU charge with a recorded cap at most.

## 7. Ban-surface triage (stop, do not retry)

The first 403/429 on a host ends that probe ladder. Classify by body and
headers, record a fact, then route around it:

| Signal | Meaning |
|---|---|
| small JSON `{"error":"IP_BANNED"}` or `"Akses ditolak"` with a small fixed length | app IP ban, ~minutes |
| `cf-ray`, "you have been blocked", distinct body length | edge/CDN block by IP score |
| cookies/session still issued next to a 404 | per-route auth/throttle, not a ban |
| gateway counter (`INVALID_SIGNATURE` × 20) | per-IP score; every attempt adds |

Signature and captcha endpoints are one-shot per IP. Do not retry, do not
parallelize, do not raise the rate.

## 8. Remediation drift

Targets change mid-engagement (gateway 403, route 404, SN stripped from HTML,
new `UNAUTHORIZED_ADMIN` error, product delisted). That is remediation, not a
failed finding:

1. timestamp the change as a fact (endpoint + old vs new response shape),
2. retest every sibling surface (view, API, PDF/export),
3. keep the earlier evidence bound to the finding.

A 401 changing from "blueprint" to `UNAUTHORIZED_ADMIN` means the route still
exists with auth added; a 404 means it was withdrawn. Check whether the signing
key was rotated (does the old static signature still validate?) — surface-only
remediation leaves the root usable.

## 9. Known negatives (do not repeat)

SQLi via ORM endpoints, mass assignment of `role`/`is_admin`, cookie tamper on
Laravel-encrypted sessions, default admin creds when the oracle says the account
does not exist, webhook forgery against a shared-secret HMAC, cache
poisoning on `no-cache`/`private` responses, XFH poisoning where the origin is
not fetched, pre-body NestJS guards reached with header ladders (identical
bytes = pre-body, stop).

## Closing rule

One request settles one question; write the fact immediately. When a response
shape changes, re-read every previously working surface before reporting or
re-closing the goal.

## Worker checklist

- [ ] Payment path identified (gateway / broker / order-mediated) with one request
- [ ] Order-code oracle, invoice lookup and session-vs-parameter keying tested once each
- [ ] List-vs-detail and HTML/PDF-vs-API parity compared
- [ ] Wildcard (`%`, `_`), array and pagination probes run on lookup parameters
- [ ] Raw 401/403 body read before any signature ladder
- [ ] Quantity/amount tamper proven by read-back arithmetic, PoC only, no payment
- [ ] First 403/429 classified and recorded; no retry storm
- [ ] Measured impact counts in the finding; negatives recorded as coverage

## Penetration testing checklist

- [ ] Existence oracle tested (login/register error text)
- [ ] Bearer object-by-code lookup tested without cookies
- [ ] Deterministic invoice/order id format derived from a live public feed
- [ ] Signed-request error body checked for leaked formula / key preview
- [ ] Supplier/broker read routes tested before any write route
- [ ] Remediation drift timestamped and sibling surfaces retested
- [ ] No real payment, no goods obtained, no code redeemed
