---
name: backdoor-shell
description: "Invoke when persistent access is explicitly in scope after RCE/upload: choose the minimal backdoor (webshell, reverse shell, token/SSH/cron/systemd), install with operator approval, verify, keep it hidden from basic checks, and plan cleanup. Non-persistent proof first."
---

# Backdoor / Shell Persistence

Companion to `rce`, `file-upload`, `payload-c2`, `local-privesc` and `credential-dumping`. A shell is not the deliverable by default — the goal is. Only install a persistent backdoor when the engagement/goal explicitly authorizes persistence, and **ask the operator first**.

## Approval gate (required for persistence)

- A transient shell used to complete the current intent (e.g. read a file, run `id`) is part of the exploit path; a **persistent backdoor** (webshell left on disk, cron/systemd/authorized_keys, new account, token, reverse shell listener) changes the target's state and can outlive the engagement.
- Before installing any persistent mechanism: call `ask_operator` with the mechanism, exact command/file path, what survives (reboot? service restart?), cleanup command, and ask for explicit approval. Denied/timeout → do not install; record an inferred fact and finish with transient proof.
- Never install persistence on multiple hosts or with multiple mechanisms in one round; one minimal mechanism, one approval, record every touched path/user/key.

## Choose the minimal mechanism

| Mechanism | Use when | Persistence | Notes |
|---|---|---|---|
| **Webshell (one-line)** | file upload / LFI→log poisoning / RCE file write | file on disk | `<?php system($_GET['c']); ?>` / JSP/ASPX equivalent; random filename; `?c=id` proof; delete after |
| **Reverse shell (handler/listener)** | egress reachable, stable interactive needed | process only (no disk) | `nc -e`, bash `/dev/tcp`, `socat`; listener via OAST/payload-c2; record PID; kill after |
| **SSH key / authorized_keys** | SSH reachable, credential path | user account | append one key with comment; record exact line; removal command |
| **Cron / systemd / scheduled task** | reboot persistence explicitly required | service/reboot | minimal command; record unit/timer path; cleanup command |
| **New user / token / API key** | goal explicitly requires durable account | account/token | capture proof, never reuse outside engagement; record id and disable/delete path |
| **Webshell via template/skin** | CMS | file on disk | keep one-line, same cleanup |

Rules: no backdoor in a shared public path; avoid modules/extensions that auto-load everywhere; no password sprinkling; no disabling logs/AV; keep the payload minimal and readable for cleanup.

## Install, verify, and prove

1. After approval: install the one minimal mechanism; write down the exact path/command/key/unit.
2. Verify as a separate request: read the command output (webshell `?c=id`, listener callback, SSH key login, cron run marker).
3. Record `reproduction` with the install request + verification request/response; bind traffic; `record_capability` (held) with proving fact/finding.
4. Minimize footprint: remove generated temp files, keep the backdoor one-line, do not enumerate the whole host unless the goal requires.

## Cleanup (before ending)

- Delete the file/unit/key/account (or revoke token) when the engagement says cleanup; record the cleanup response, or if cleanup is not authorized, state the persistence path + evidence and hand it to the operator/planner as a fact. Never leave a second backdoor "just in case".

## Worker checklist

- [ ] Persistence explicitly authorized; `ask_operator` approval reply recorded before installing
- [ ] One minimal mechanism chosen; exact path/command/user/key recorded
- [ ] Verified with a separate request; output/proof captured
- [ ] Traffic + reproduction bound; `record_capability` held with proving ref
- [ ] Cleanup done (or persistence path handed over); no extra backdoors

## Penetration testing checklist

- [ ] Transient shell/command proof already obtained before persistence
- [ ] Mechanism fits the goal (webshell vs reverse shell vs key/cron/systemd)
- [ ] Approval for persistence obtained; denial respected
- [ ] Verification and cleanup documented; touched objects/ids listed
- [ ] No destructive changes, no log/AV tampering, no broad host enumeration
- [ ] Evidence carries install request/response, verification and cleanup status
