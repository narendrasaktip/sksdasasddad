---
name: session-management
description: "Invoke when the target issues a session — cookie, JWT, server-side token or URL session id: audit cookie flags and token entropy, session fixation, logout/timeout invalidation, exposed session variables and hijacking, then prove impact by replay or cross-session access."
---

# Session Management (WSTG-SESS)

Companion to `csrf`, `jwt-oauth`, `xss`, `auth-account-lifecycle`, `web-authz-testing`. Per-test WSTG 4.2 playbooks for the high-yield tests live in `references/`; open the matching one before writing a probe. CSRF → `csrf`, JWT → `jwt-oauth`.

Attribution: playbooks adapted from CyberStrike `OWASP_WSTG_4.2` (AGPL-3.0), based on OWASP Web Security Testing Guide 4.2 (CC BY-SA 4.0).

## Boundaries

- Testing session handling on an **authorized** account/session you already hold (given credentials or a self-registered account). Never brute-force session ids or run entropy attacks against live tokens without the goal requiring it.
- A missing cookie flag alone is an **inferred fact**; the finding needs a live effect (theft via XSS/HTTP downgrade, fixation accepting an attacker-chosen id, logout leaving the session usable).
- Keep traffic bound: capture the session issue / login / reuse exchanges with `traffic_search` → `traffic_get` and cite them in `report_finding`.

## Test index

| Reference | Test | Use when |
|---|---|---|
| [wstg-sess-02](references/wstg-sess-02.md) | Cookie attributes | cookie lacks `HttpOnly`/`Secure`/`SameSite`, wrong `Path`/`Domain` |
| [wstg-sess-03](references/wstg-sess-03.md) | Session fixation | id does not rotate at login; id accepted in URL/query |
| [wstg-sess-06](references/wstg-sess-06.md) | Logout functionality | old token still works after logout / only client-side cookie cleared |
| [wstg-sess-07](references/wstg-sess-07.md) | Session timeout | idle/absolute timeout missing or server still accepts expired token |

Also check without a separate playbook: token entropy/format (sess-01), id exposed in URL/Referer/log/body (sess-04), session variable reuse across flows (sess-08), hijack replay from another client (sess-09), concurrent sessions not invalidated (sess-11).

## Phase 1: map the session surface

- Capture the auth exchange: cookie names, `Domain`/`Path`/`Expires`/`Max-Age`, `HttpOnly`/`Secure`/`SameSite`; non-cookie tokens (`Authorization: Bearer`, custom headers), URL session ids, `__Host-`/`__Secure-` prefix mismatches.
- Token structure: format, length, alphabet, encoding (base64/JWT), timestamp or counter segments, server-side vs stateless.
- Where the session lives: cookie store, localStorage, server-side row, URL; `Set-Cookie` on login, refresh, logout.
- Load `playwright-cli` `references/storage-state.md` when session state needs to be captured/replayed in the browser.

## Phase 2: test the lifecycle

1. **Flags & transport** (sess-02): check each cookie; test plain-HTTP downgrade and XSS reachability.
2. **Rotation** (sess-03, sess-11): compare id before/after login, after password change, after logout; replay old id with a fresh request.
3. **Invalidation** (sess-06, sess-07): log out server-side, then replay the old token; check idle/absolute expiry server-side, not just client `Expires`.
4. **Entropy & reuse** (sess-01, sess-08): sample a handful of ids (never mass-request), compare structure; test session puzzling by injecting another flow's variable.
5. **Hijack & cross-session** (sess-09, sess-11): replay a leaked token from a second client/IP/UA; log in twice and check the first session.
6. **JWT / CSRF**: delegate to `jwt-oauth` / `csrf` when the session is a JWT or the bug is a missing CSRF token.

## Phase 3: prove

- Show the affected request/response pair and the second session's reaction; a flag warning without replay proof stays an inferred fact with the block noted.
- Record the pre/post token values, and bind traffic refs. If a hijack yields access beyond the current role, record the capability/finding escalation path.
- If the session looks healthy after the relevant tests, record the checked tests as coverage (`record_coverage`) so the planner does not re-dispatch.

## Worker checklist

- [ ] Session tokens identified (cookie, header, URL) with flags and structure recorded
- [ ] Rotation tested at login, password change and logout
- [ ] Old token replayed after logout / expiry / password change
- [ ] Exposed session variables checked (URL, Referer, body, cache)
- [ ] Relevant `references/wstg-sess-*.md` playbook consulted for the weakness found
- [ ] Exploit proven live (replay / cross-session / forged token) and traffic bound on `report_finding`

## Penetration testing checklist

- [ ] Cookie flags (`HttpOnly`, `Secure`, `SameSite`, `Path`, `Domain`, prefixes) checked
- [ ] Session id entropy/format sampled and assessed
- [ ] Fixation, rotation, timeout, logout invalidation verified server-side
- [ ] Session variables and concurrent sessions checked for reuse
- [ ] CSRF / JWT / hijack tested where the session type applies
- [ ] Evidence carries the original issue, the replay request and the server response
