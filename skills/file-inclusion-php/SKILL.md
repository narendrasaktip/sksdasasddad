---
name: file-inclusion-php
description: "PHP file inclusion testing: wrappers (php://filter, data://, expect://), log poisoning, session/temp file inclusion, and RCE/file-read proof."
---

# PHP File Inclusion

Companion to `lfi-traversal`. The generic traversal skill covers path reads; this one covers PHP wrappers and inclusion-to-RCE chains.

## Phase 1: confirm inclusion

- Parameters: `page`, `file`, `include`, `template`, `lang`, `view`, `module`, `doc`
- `?page=php://filter/convert.base64-encode/resource=index.php` → base64 source; a working read means absolute/local file inclusion
- Try traversal to `/etc/passwd` first (see `lfi-traversal`); distinguish read vs include (suffix behavior, `.php` auto-append)

## Phase 2: wrappers and chains

- **php://filter**: source read, chain filters (`convert.iconv.*`, `zlib.deflate`) to build RCE payload without upload (PHP filter chain generator)
- **php://input** / **data://**: `?page=data://text/plain;base64,PD9waHAgc3lzdGVtKCdpZCcpOz8+` when `allow_url_include=On`
- **Log poisoning**: inject PHP into access log via User-Agent, then include `/var/log/apache2/access.log`
- **Session/tmp**: `php://filter` on `/tmp/sess_<PHPSESSID>` or uploaded temp file; `/proc/self/environ`
- **expect://**: only if enabled; command output returned
- **Auto-append bypass**: trailing `/`, `%00`, `?.php`, double URL-encoding when `.php` is appended

## Phase 3: prove

- Show the request and the included source/output or command response (`id`/`whoami` only first)
- Keep RCE bounded; clean up any uploaded file

## Worker checklist

- [ ] Read primitive confirmed before RCE attempts
- [ ] Wrapper payloads URL-encoded correctly; base64 verified
- [ ] Log/session poisoning payload placed and included
- [ ] RCE proof limited to `id`/`whoami` output
- [ ] `report_finding` only after file content or command output is observed

## Penetration testing checklist

- [ ] Inclusion params and suffix rules identified
- [ ] php://filter, data://, php://input, expect:// tried per config
- [ ] Log/session/temp poisoning chains tested
- [ ] RCE impact escalated as far as the engagement allows
- [ ] Evidence carries request and included output/source
