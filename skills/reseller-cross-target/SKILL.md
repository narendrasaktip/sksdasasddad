---
name: reseller-cross-target
description: "Invoke when the task has a related target (related_targets: reseller/upstream/shared backend/payment/auth). Test cross-target trust boundaries without leaving this task's approved scope."
---

# Reseller / Cross-Target Relationship Testing

A reseller or white-label site often shares auth, invoice/order ID space, payment callbacks, vouchers, CDN/cache and reseller APIs with the main site. Test the relationship, not just each site alone.

## Boundaries

- Use only assets inside the **current task's approved scope**. A related target never grants scope or egress by itself.
- related_targets and findings from another task are hints, never proof for this task's goals. Evidence must be HTTP traffic captured for this task.
- Do not reuse credentials from another brand unless the task owns them or the operator provided them.

## Test matrix

1. **Auth/session**
   - Login on reseller -> call main API with the same JWT/session/cookie; reverse direction.
   - Password-reset token, OTP, magic link, OAuth redirect, SSO relay across brands.
   - Cookie Domain scope, SameSite, shared session store.

2. **Invoice/order identity**
   - Order/invoice ID from reseller on main endpoints and vice versa.
   - Swap shop_code, brand_id, tenant_id, merchant_id, Host, X-Forwarded-Host, X-Tenant.
   - Compare response schemas, masked fields and error oracles.

3. **Payment callback / gateway**
   - Replay reseller payment callback/notification to main (and reverse).
   - Tamper amount/status/signature/return URL; same signature secret or shared gateway.
   - Race confirmation across both brands.

4. **Voucher / digital goods**
   - Voucher code from reseller redeem/check on main.
   - Double-spend or race one voucher across two brands/orders.
   - Voucher enumeration via invoice or public feed.

5. **Reseller API surface**
   - Inspect reseller JS/panel for upstream API keys, merchant Bearer, x-api-key, wholesale price fields.
   - Mass assignment on reseller pricing/role/tenant fields -> check upstream invoice or balance.

6. **Edge/cache/cookie**
   - Shared CDN cache poisoning, CORS allowlist, iframe/postMessage origin trust, cookie/SSRF/Host-header routing.

## Completion self-check

- [ ] Verified the relation from evidence (shared API schema, payment gateway, invoice format, JS bundle, key/merchant ID) - not just domain names.
- [ ] Found a concrete cross-target differential or recorded a negative fact.
- [ ] Every request/response is bound to this task's traffic and inside approved scope.
- [ ] Recorded reusable pattern card/lesson (reseller-cross-target, vulnclass, prerequisite, oracle, pitfall).

## Worker checklist
- [ ] Relation verified from concrete evidence (shared API schema, payment gateway, invoice format, JS bundle, key/merchant ID), not only domain names
- [ ] Tested only assets inside this task's approved scope; related-target findings treated as hints, never proof
- [ ] One concrete cross-target differential found and captured as this task's HTTP traffic, or a precise negative recorded with the blocking factor
- [ ] Every request/response bound to this task's traffic; no credentials reused from another brand without ownership/operator approval

## Penetration testing checklist
- [ ] Auth/session tested both directions: JWT/session/cookie reuse, reset/OTP/OAuth/SSO relay, cookie Domain/SameSite/shared store
- [ ] Invoice/order identity tested: ID swap, shop_code/brand_id/tenant_id/merchant_id/Host/X-Forwarded-Host/X-Tenant swap, response schema/error oracle compare
- [ ] Payment callback replayed and tampered (amount/status/signature/return URL) across both brands; race confirmation checked
- [ ] Voucher/digital goods cross-redeem and double-spend/race tested
- [ ] Reseller API surface inspected for upstream keys, wholesale price fields and mass assignment; upstream effect verified by read-back
- [ ] Edge/cache/cookie tested: shared CDN cache poisoning, CORS allowlist, iframe/postMessage origin trust, cookie/SSRF/Host-header routing
