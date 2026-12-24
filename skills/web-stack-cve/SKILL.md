---
name: web-stack-cve
description: "Invoke when a web stack may have a vulnerable component — PHP/Apache/nginx, Node.js/Express, Next.js, Java/Spring/Tomcat, Python/Django/Flask, Ruby/Rails, databases (MySQL/Postgres/MongoDB/Redis/Elasticsearch) and middleware (Docker/K8s/Jenkins/Grafana): fingerprint every layer and package version, map CVE advisories per component/module, and verify a live trigger."
---

# Web Stack & Module CVE Testing (PHP / Apache / nginx / framework)

Companion to `recent-cve`, `exploit-db`, `metasploit`, `patch-diff`, `exposed-config`, `web-stack` fingerprinting (`api-recon`/`bbot-recon`).

## Rule

**Never stop at the PHP version.** A stack has layers; any layer can be the vulnerable component:

`OS/libc → web server (Apache/nginx/LiteSpeed/IIS) + its modules → runtime/SAPI (PHP/Node/Java/Python/Ruby/Go) → extensions/modules → framework/CMS/JS app (Laravel/WordPress/Next.js/Express/Django/Spring/...) → databases/middleware (MySQL/Postgres/MongoDB/Redis/Elasticsearch/Docker/K8s/...) → composer/npm/pip/gem packages → app code`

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

### Non-PHP / Node.js / Next.js / framework layers

| Component | Fingerprint (passive first) | CVE / exploit class to check (map exact version) |
|---|---|---|
| **Node.js runtime** | `Server`/error stack (`node:internal`, `at async`), `X-Powered-By`, `process.version` leak in debug, `/package.json` | Node HTTP/HTTP2 request smuggling, permission model bypass, V8/llhttp DoS/RCE classes; runtime version from error/headers only if exposed |
| **Express / Fastify / Koa / Hapi** | `X-Powered-By: Express`, 404/error body shape, `etag` style, `/package.json`/lockfile | framework middleware auth bypass, path traversal, body parser prototype pollution, `send`/`static` exposure |
| **Next.js** | `x-powered-by: Next.js`, `/_next/static/<buildId>/...`, `__NEXT_DATA__`, `/_next/data/...json`, `x-nextjs-*`, build manifest | middleware auth bypass (CVE-2025-29927 class), image-optimization SSRF/DoS, SSR/cache poisoning, path traversal, source-map/`__NEXT_DATA__` leaks |
| **React/Vue/Angular SPA** | JS bundles/source maps, API base URLs, `/_next/static`, `vite`/`webpack` chunks | client-side routing/auth bypass, exposed source maps/secrets, XSS in SSR hydration; server-side CVE only via its API/stack |
| **npm dependencies** | `package.json`, `package-lock.json`, `node_modules` exposure, JS source maps | known package CVEs: prototype pollution (`lodash`, `serialize-javascript`), JWT (`jsonwebtoken`), SSRF (`axios`, `undici`), path traversal (`express`/`send`), template engines (`ejs`, `handlebars`, `pug`) |
| **Java / Tomcat / Spring / Struts / JBoss / Weblogic / Jenkins** | `Server: Apache-Coyote`, `JSESSIONID`, `/actuator`, `/manager/html`, error pages, `X-Application-Context` | Spring4Shell/Spring Cloud Function, Log4Shell (JNDI callback via `oast_new`), Struts OGNL, Tomcat AJP/Manager/Ghostcat, Java deserialization (`ysoserial` classes), Jenkins script console |
| **Python / Django / Flask / FastAPI / Werkzeug** | `Server: Werkzeug`, `csrftoken` (Django), `/admin`, `/docs`/`/openapi.json`, debug traceback pages | Django debug/secret key/deserialization, Werkzeug debug console RCE, path traversal, SSTI (Jinja2), Python package CVEs |
| **Ruby / Rails / Rack** | `X-Runtime`, `_rails_session`, error pages | Rails dev mode console/RCE, deserialization, `rack` CVEs, secret_key_base leak |
| **Go / other runtime** | `Server` headers, build info/debug `pprof` (`/debug/pprof`) | exposed pprof/expvar, middleware auth/path traversal, Go stdlib CVEs per version |
| **API gateways / proxies** | `Server`, `Via`, `X-Envoy-*`, `Kong`/`Traefik` headers, admin ports | Kong/Traefik/Envoy/HAProxy admin API exposure, path normalization/auth bypass, HTTP smuggling |
| **Databases / datastores** | port banners (`nmap -sV`), web UIs (phpMyAdmin/Adminer/Mongo Express/Redis Commander/Elasticsearch/Kibana), `/version`, `/health`, error pages | MySQL/MariaDB auth bypass/RCE classes, PostgreSQL `COPY PROGRAM`/RCE (needs SQLi/creds), MSSQL xp_cmdshell, MongoDB unauth, Redis unauth/`CONFIG SET` RCE, Elasticsearch scripting/RCE/unauth, ClickHouse HTTP interface, CouchDB admin party, Memcached unauth |
| **DevOps / infra services** | Docker API `:2375/version`, Kubernetes API `:6443/version`, etcd/Consul, RabbitMQ management, Kafka, Prometheus/Grafana `/metrics` `/actuator` | Docker API unauth→host takeover, K8s anonymous/auth bypass, etcd key read, Jenkins/GitLab RCE chains, Grafana plugin/API auth bypass |

- Probe management surfaces with harmless GET/HEAD first; a DB banner is an inferred fact until a query/API/auth action proves access. Active DB exploitation outside the app (direct port) is an operation against the database asset — keep it inside task scope/allowlist and use the `cloud-*`/`network-penetration-testing`/class skill.
- `package.json`/`package-lock.json`/`composer.lock` exposure gives exact dependency versions — run per-package advisory lookup (npm/GitHub advisory for JS, Packagist for composer). A public source map (`*.js.map`) can reveal the exact API/routes/auth code.

Quick passive pass (headers + common exposed files, one GET each):

```bash
python3 skills/web-stack-cve/scripts/stack_probe.py --url https://target.tld --impersonate chrome
```
Prints JSON: base headers, useful exposed paths (package.json/composer.lock/.env/server-status/Next build/_next, /actuator, /metrics, etc.) and stack hints. Use it to pick the layers to fingerprint with npm/Packagist advisories, `searchsploit`, and `nuclei` — exposed `package.json`/`package-lock.json`/`composer.lock` is the highest-value find for dependency CVEs.

## Phase 2: CVE lookup per component/module

1. `web_search` `"<component> <exact version> CVE"` per layer (PHP core, SAPI, extension, Apache/nginx + module, framework package); NVD/GHSA/vendor advisory/PSIRT; cite URL. Run `cve_intel` on every candidate CVE id (fed 5, comma list) to rank by KEV (exploited in the wild) and EPSS before spending probes — intel is a lead, not proof.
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

- [ ] Each layer fingerprinted: web server, runtime/SAPI (PHP/Node/Java/Python/Ruby), extensions/modules, framework/JS app packages, **databases/middleware/devops** (exact version + evidence)
- [ ] Runtime + extensions/modules + package locks + DB/middleware/management surfaces enumerated (not just the language version)
- [ ] CVE lookup per component/module advisory URL version-range check; `cve_intel` KEV/EPSS priority used
- [ ] `searchsploit`/`metasploit`/`nuclei` checked; custom template if preinstalled is stale
- [ ] Live trigger proof for the vulnerable component; version-only = inferred fact
- [ ] Traffic + reproduction bound; capability recorded if foothold

## Penetration testing checklist

- [ ] Web server + modules version fingerprinted
- [ ] Runtime/SAPI (PHP/Node/Next/Java/Python/Ruby/Go) + extensions/modules + framework packages enumerated
- [ ] Databases (MySQL/Postgres/MariaDB/MongoDB/Redis/Elasticsearch/etc.) and middleware (Docker/K8s/etcd/RabbitMQ/Jenkins/Grafana) version/port/UI checked where exposed
- [ ] Per-component CVE/advisory mapping and applicability verified
- [ ] Configuration/misconfig CVEs checked (phpinfo, fpm path, exposed panels)
- [ ] Impact measured; evidence carries fingerprint + live trigger
