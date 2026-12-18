---
name: web-stack-cve
description: "Invoke when a web stack (PHP/Apache/nginx/Lighttpd/IIS/LiteSpeed) may have a vulnerable component: fingerprint the web server, PHP SAPI, extensions/modules and framework packages (composer.lock, package.json), map CVE advisories per component/module (not just the PHP version), and verify a live trigger."
---

# Web Stack & Module CVE Testing (PHP / Apache / nginx / framework)

Companion to `recent-cve`, `exploit-db`, `metasploit`, `patch-diff`, `exposed-config`, `web-stack` fingerprinting (`api-recon`/`bbot-recon`).

## Rule

**Never stop at the PHP version.** A stack has layers; any layer can be the vulnerable component:

`OS/libc → web server (Apache/nginx/LiteSpeed/IIS) + its modules → PHP runtime/SAPI (php-fpm/mod_php/php-cgi) → PHP extensions → framework/CMS (Laravel/WordPress/Symfony/...) + composer/npm packages → app code`

Each layer needs its own fingerprint + CVE/advisory check, because a patched PHP core with an old `php-fpm`/`imagick`/`mod_http2` is still exploitable.

## Phase 1: fingerprint every layer

| Layer | Commands / signals | What it reveals |
|---|---|---|
| Web server | `Server` header, `X-Powered-By`, error page format, `OPTIONS`, `TRACE`, `Server-Timing` | Apache/2.4.x / nginx/1.x / LiteSpeed / IIS / Caddy |
| Apache modules | `Server` + behavior; `/server-status`, `/server-info` if exposed; `mod_http2` (`curl --http2 -I`), `mod_proxy`, `mod_rewrite`, `mod_wsgi`, `mod_security`, `mod_dav`; `apachectl -M` / `httpd -M` only if shell/RCE exists | module + version for module CVEs |
| nginx modules | `nginx -V` only if shell; externally: `--http2`/`--http3` behavior, `X-Accel-Redirect`, error pages, `ngx_http_dav`, `lua`, `perl`, `passenger`, `stream` | HTTP/2/3 or module CVEs |
| PHP core/SAPI | `X-Powered-By: PHP/8.x`, `PHPSESSID`, `phpinfo()`/debug endpoint, `/phpinfo.php`, error stack; `?=PHP`, `php-fpm` badge/`php-cgi` behavior (`cgi-fcgi`, path-info probe) | PHP 8.x + php-fpm vs mod_php vs php-cgi |
| PHP extensions | `phpinfo()` output (`Loaded Configuration`, ` extensions`),`/vendor/composer/installed.json`, `php -m` only if shell; common risky: `imagick`, `gd`, `libxml`, `xmlreader`, `curl`, `openssl`, `openssl`, `exif`, `zip`, `phar`, `soap`, `ldap`, `ffi`, `opcache` | extension CVEs (e.g. Imagick/GD, XML, SOAP) |
| Framework/CMS | `composer.lock`, `composer.json`, `/vendor/composer/installed.json`, `package-lock.json`, `/wp-json`, `readme.txt`, `/sites/default`, debug pages (`_ignition/health-check`, Whoops) | exact package versions — check advisories per package |
| Exposed files | `/.env`, `/.git`, `/server-status`, `/phpinfo.php`, `/backup`, source maps | leaks version/config/credentials |

- Record *each* component with its exact version and evidence in a fact; do not collapse to "PHP 8.2".

## Phase 2: CVE lookup per component/module

1. `web_search` `"<component> <exact version> CVE"` for every layer (PHP core, SAPI, each extension, Apache/nginx + module, framework package); NVD/GHSA/vendor advisory/PSIRT; cite URL.
2. `exploit-db`: `searchsploit --id "<component> <version>"`; `metasploit` module check.
3. `nuclei -u URL -t /opt/nuclei-templates/cves/` or a small custom template for the version/response marker; verify the preinstalled set isn't older than the CVE.
4. Common high-yield classes to check first:
   - **PHP**: `php-cgi` argument injection (CVE-2024-4577 class), PHP-FPM path traversal (CVE-2019-11043 class), `phar://` deserialization, `unserialize`, `FILTER_VALIDATE` bugs, extension bugs (Imagick/GD image decode, XML/SOAP/ldap).
   - **Apache**: `mod_http2`/`mod_proxy`/`mod_rewrite` CVEs, path traversal/confusion, `mod_cgi` argument injection, `.htaccess`/misconfig.
   - **nginx**: HTTP/2/HTTP/3 module CVEs, `X-Accel-Redirect`/path traversal, `ngx_http_dav`, Lua/Perl module, misconfigured `alias`/`try_files`, `off-by-slash`.
   - **Framework/CMS**: Laravel (Ignition RCE, deserialization), WordPress plugin/core, Symfony, Drupal, Spring; use `composer.lock`/advisory mapping and `patch-diff`.
5. Check *configuration* CVEs too: `cgi.fix_pathinfo`, `display_errors`, exposed `phpinfo`, `mod_status`, `server-info`, `.env`/`.git` exposure.

## Phase 3: verify live

- Trigger the minimal PoC for the specific component (command output/file read/response marker); a version match is an inferred fact, not a finding.
- Use `http_client.py` / `cfprobe.py` for WAF/TLS; respect scope/rate; no destructive payloads.
- Bind traffic + `reproduction`; if shell/foothold gained, `record_capability`.
- If no CVE applies: record the stack versions as facts and move to misconfiguration/exposure/class-specific skills (e.g. `file-upload`, `lfi-traversal`).

## Worker checklist

- [ ] Each layer fingerprinted: web server, SAPI, PHP core, extensions, framework/packages (exact version + evidence)
- [ ] Extensions/modules enumerated (phpinfo/composer/installed/behavior/headers), not just PHP version
- [ ] CVE lookup per component/module with advisory URL and version-range check
- [ ] `searchsploit`/`metasploit`/`nuclei` checked; custom template if preinstalled is stale
- [ ] Live trigger proof for the vulnerable component; version-only = inferred fact
- [ ] Traffic + reproduction bound; capability recorded if foothold

## Penetration testing checklist

- [ ] Web server + modules version fingerprinted
- [ ] PHP SAPI (fpm/mod_php/cgi) + extensions + framework packages enumerated
- [ ] Per-component CVE/advisory mapping and applicability verified
- [ ] Configuration/misconfig CVEs checked (phpinfo, fpm path, exposed panels)
- [ ] Impact measured; evidence carries fingerprint + live trigger
