---
name: phishing
description: "Phishing and social-engineering testing (authorized): landing-page/site cloning, credential capture app, email/SMTP delivery checks, link tracking, and measurable campaign proof within the engagement's rules."
---

# Phishing / Social Engineering

Companion to `auth-account-lifecycle`, `dorking` and `open-redirect`. Only run where the engagement explicitly authorizes phishing/social engineering; never target real users outside the agreed list. Prove with an authorized test recipient/account and measurable interaction.

## Boundaries

- Written approval in the engagement is required for phishing; target list and identities come from the operator (use test accounts/mailboxes you own).
- Do not impersonate a real third-party brand beyond the authorized scenario; keep landing-page domains labelled as testing where required.
- No credential harvesting from real users; use a benign tracking form that records only the test submission, never store real passwords.
- Clean up infrastructure and report every host/domain/mailbox used.

## Phase 1: prepare

- Pretext and recipient list from the operator; check SPF/DKIM/DMARC of the sending domain needed for delivery.
- Landing page: clone only the login page needed (form action → your tracking endpoint), strip sensitive scripts; host on an authorized domain; HTTPS.
- Tracking: unique token per recipient (redirect/open/click/submit), callback to `oast_new`/listener; log timestamp/user-agent/IP only for the test set.
- Email variants: primary + one fallback; no office macro/executable attachments unless explicitly approved.

## Phase 2: run and measure

- Send to the authorized test recipients only; small batches; respect rate limits of the mail provider.
- Verify delivery (SPF/DKIM/DMARC, spam score), tracking callbacks, and form submission capture (test recipient only).
- Record the exact email template, sender domain, landing URL, token and timestamps; do not harvest credentials from any non-test submission (if one arrives, stop and report to operator).

## Phase 3: report

- Metrics: sent, delivered, opens, clicks, submissions (denominator). Show template + landing page + tracking log snippet.
- If credential capture is authorized: show only the test account submission and the resulting login test; never store real passwords.
- Takedown: remove landing page/listener after the campaign; list domains/IPs/mailboxes used.

## Worker checklist

- [ ] Written authorization + recipient list confirmed before sending
- [ ] Test domains/mailboxes used; SPF/DKIM/DMARC checked
- [ ] Landing page minimal; real credentials never stored from non-test users
- [ ] Tracking callbacks recorded; campaign measurement captured
- [ ] `report_finding` only with measured interaction and authorized scope

## Penetration testing checklist

- [ ] Approval and target list sourced from operator
- [ ] Email/landing/tracking infrastructure within scope and cleaned up
- [ ] Delivery and interaction measured (sent/delivered/click/submit)
- [ ] Credential handling limited to test accounts
- [ ] Evidence carries template, is not real-user data, and tracking proof
