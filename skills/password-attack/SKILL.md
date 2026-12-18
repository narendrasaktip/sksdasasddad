---
name: password-attack
description: "Password attack testing: password spraying, credential stuffing, lockout/rate-limit bypass, default credentials, and hash cracking; proof requires a valid authentication or recovered credential."
---

# Password Attacks

Companion to `auth-account-lifecycle` and `active-directory`. A finding is proven only when a password works (authenticated session) or a hash is cracked to a usable credential — a lockout or timing difference alone is not a finding.

## Phase 1: pick the target and policy

- Identify login endpoints (web/API/SSO/AD/LDAP), username format, MFA presence, lockout policy
- Read the lockout/rate-limit behavior first (a few wrong attempts on one test account) to avoid locking real accounts
- Build a small username list from scope (known employees/emails from exposed metadata) and a password list from breach patterns/defaults (`password`, `Welcome1`, `Company2024!`, `changeme`, etc.)

## Phase 2: attacks

- **Spraying**: one password across many usernames, low attempts per account (1-3), slow pace, observe `valid` vs `invalid` response differences
- **Default credentials**: vendor/app defaults on admin panels, devices, databases exposed in scope
- **Credential stuffing**: only with provided/authorized credential lists; bounded attempts
- **Rate-limit/lockout bypass**: X-Forwarded-For rotation, case/whitespace normalization of username, alternative endpoints, case-insensitive lockout bypass, Unicode normalization
- **Hash cracking**: identify hash type (bcrypt/argon2/sha1/ntlm), crack with bounded wordlist/mask in scope; never report a spray without success

## Phase 3: prove

- Show the login request and response establishing a session, or the cracked plaintext matching the stored hash
- Do not reuse a real user's password outside the engagement; stop once valid access is confirmed

## Worker checklist

- [ ] Lockout policy verified before spraying
- [ ] Attempts bounded and slow; no account locked
- [ ] Valid vs invalid response distinguished with a known test account
- [ ] Success verified by authenticated endpoint read
- [ ] `report_finding` only after valid auth or recovered credential

## Penetration testing checklist

- [ ] Login surfaces enumerated (web, API, SSO, AD, LDAP, default panels)
- [ ] Default credentials variants tested
- [ ] Rate/lockout bypass techniques attempted where in scope
- [ ] Credential stuffing only with authorized list
- [ ] Evidence carries login response/session or cracked hash proof
