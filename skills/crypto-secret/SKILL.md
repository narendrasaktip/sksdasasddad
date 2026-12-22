---
name: crypto-secret
description: Recover, crack, or forge cryptographic secrets and tokens (JWT signing keys, HMAC/signed request params, reset/OTP tokens, API keys, voucher/activation codes) via an offline-first ladder, then prove the forge by an observed acceptance on the real endpoint. Use when a target signs, issues, or embeds tokens/codes whose trust boundary is client-reachable.
---

# crypto-secret

Recover, crack, or forge a secret/token, then prove it on the real endpoint. Offline-first: never burn live requests guessing a secret when local verification can rule candidates out.

## When to use
- Client-computable signatures (custom HMAC/SHA256 schemes, x-gorgon-style headers, signed query/body params).
- JWT/OAuth/SAML tokens with weak keys, alg confusion, or unsigned acceptance.
- Reset/OTP/voucher/activation codes that are short, predictable, time-derived, or PRNG-based.
- Hardcoded keys, seeds, or fallback tokens surfaced in JS bundles, docs, or source.

## Phase 1 — Capture and classify
1. Capture one valid sample of the token/code/signature AND the exact canonical input string that was signed (method, path, sorted params, body, timestamp, nonce).
2. Identify the algorithm: read client code (bundle/source) for the signing routine, key/seed literals, and fallback values. Note any parameter the signature does NOT cover.
3. Classify predictability: hardcoded key / weak random / timestamp-derived / sequential ID / JWT alg / hash-crackable.

## Phase 2 — Offline recovery ladder (cheapest rung that works)
1. Hardcoded or fallback keys from JS bundle, source, docs, or env leakage.
2. Known-default / vendor keys and dictionary candidates; verify against the captured (input, signature) pair locally.
3. Algorithm confusion: alg=none, RS256->HS256 key confusion, unsigned/empty signature acceptance.
4. Length extension / HMAC-vs-hash confusion.
5. Weak PRNG / time-derived codes: brute a bounded timestamp window (± seconds) against the captured pair; account for timezone offsets (e.g. WIB UTC+7).
6. Offline hash cracking (hashcat/john) with a targeted wordlist/mask only after offline verification is set up.
7. If the scheme is sound and keys are strong: STOP, record the negative, do not brute-force the live endpoint.

## Phase 3 — Verify locally, then forge
1. Recompute the candidate signature/token and confirm exact match to the captured sample (byte-equal) before any live use.
2. Produce the forged token/code for the target object (e.g. tampered amount/quantity/order, higher privilege).
3. Confirm the candidate is deterministic and replayable.

## Phase 4 — Prove acceptance on the live endpoint (PoC)
1. Send exactly ONE forged request under the authorized scope; capture the verbatim request/response exchange for traffic binding.
2. Confirm the server accepted the forged secret/token (state change or data returned). Prefer minimal PoC (smallest order/amount, no real goods/funds, no redemption/spend of vouchers).
3. Respect rate limits and scope; never mass-redeem or mass-harvest.
4. REDACT secret/code values in findings, reports, and logs.

## Completion self-check
- [ ] Captured (input, signature/token) sample recorded.
- [ ] Algorithm and key/seed identified from client code or offline analysis.
- [ ] Candidate recomputed and matched locally to the captured sample.
- [ ] One live PoC exchange captured proving acceptance (verbatim request + response).
- [ ] Severity/impact stated (what the forged secret grants), secret values redacted, no real goods/funds obtained.

## Worker checklist
- [ ] Captured one valid sample of the token/code/signature AND its exact canonical signed input before trying anything
- [ ] Signing algorithm, key/seed literals and fallback values read from client code or offline analysis, not guessed
- [ ] Candidate recomputed and matched byte-equal to the captured sample before any live use
- [ ] One minimal live PoC exchange captured as verbatim request/response proving acceptance (or a precise negative recorded with the blocking factor)
- [ ] No live brute-force of server-secret tokens; no mass redemption/harvest; secret values redacted in findings

## Penetration testing checklist
- [ ] Hardcoded / fallback / vendor-default keys checked from JS bundles, source, docs and config leaks
- [ ] Algorithm confusion tested where relevant: alg=none, RS256->HS256, kid/jku/x5u injection, empty signature
- [ ] Length-extension and HMAC-vs-hash confusion tested
- [ ] Weak PRNG / time-derived codes tested within a bounded timestamp window (including timezone offsets)
- [ ] Offline dictionary/mask cracking run on a targeted wordlist after local verification is set up
- [ ] Forgery proven with an observed acceptance on the real endpoint, impact stated (what the forged secret grants)
