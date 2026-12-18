---
name: saml-sso
description: "SAML/SSO testing: XML signature wrapping (XSW), assertion tampering, missing signature verification, Replay/NotOnOrAfter bypass, metadata and ACS abuse, and authentication bypass proof."
---

# SAML / SSO Testing

Companion to `jwt-oauth`. A finding requires a forged or replayed assertion that gets you authenticated as another identity or role — an unverified XML edit that still fails the signature check is a lead only.

## Phase 1: map the flow

- Capture the IdP metadata, the SP `ACS`/reply URL, `Issuer`, `Audience`, `Recipient`/`Destination`, `NameID`, attributes (email, role, groups)
- Check whether the Response, the Assertion, or both are signed; which canonicalization/transform algorithm is used
- Look for `SignatureMethod`/`DigestMethod` weaknesses (`RSA-SHA1`, `none`) and whether the SP validates `InResponseTo`

## Phase 2: attacks

- **Signature wrapping (XSW)**: move the signed assertion to a non-validated position while a forged assertion is where the parser reads identity (classic XSW1–XSW8 payloads); use the `xxe-testing` XML parsing knowledge
- **Assertion tampering**: change `NameID`/`role`/`email` before signing validation; test if the SP re-validates signature after parsing all assertions
- **Missing signature check**: strip the signature block and send an unsigned assertion; test `SignedInfo` reference URI manipulation
- **Replay / expiry**: reuse a captured assertion after SP logout; test `NotOnOrAfter`/`IssueInstant` validation
- **Metadata/ACS confusion**: tamper with `AssertionConsumerServiceURL`, `RelayState`, `Destination`, or error/status handling

## Phase 3: prove

- Show the crafted SAMLResponse (base64) and the resulting authenticated session or protected-endpoint response as the forged user/role
- Do not rely on client-side redirect alone; read back a protected API with the new session

## Worker checklist

- [ ] Baseline IdP→SP exchange captured (assertion, signature, attributes)
- [ ] Whether Response and/or Assertion are signed identified
- [ ] XSW payload tested against the live SP; tamper + unsigned tried
- [ ] Replay/expiry validation tested
- [ ] `report_finding` only after authentication/privilege as forged identity is shown

## Penetration testing checklist

- [ ] SP metadata, ACS, audience, issuer, NameID/attributes mapped
- [ ] Signature/digest algorithms and validation order tested
- [ ] XSW, unsigned, tampered-attribute and replay variants tried
- [ ] Impact measured (login as another user / admin)
- [ ] Evidence carries crafted SAMLResponse and post-login protected response
