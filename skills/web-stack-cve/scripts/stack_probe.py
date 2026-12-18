#!/usr/bin/env python3
"""Fingerprint web-stack layers and common exposed surfaces (passive GET/HEAD).

Outputs a JSON summary of headers + useful exposed paths so a worker can route
to the right component/module CVE checks (PHP/Apache/nginx/Node/Next.js/DB/etc).
No aggressive scanning: one request per path, with the target's proxy env.

    stack_probe.py --url https://target.tld [--impersonate chrome] [--cookie-jar f.json]
"""
import argparse
import json
import re
import sys

try:
    from curl_cffi import requests as creq
except Exception:
    creq = None
try:
    import requests as rq
except Exception:
    rq = None

PATHS = [
    "/", "/robots.txt", "/.env", "/.git/HEAD", "/package.json", "/package-lock.json",
    "/composer.json", "/composer.lock", "/server-status", "/server-info", "/phpinfo.php",
    "/_next/static/", "/manifest.json", "/api/health", "/health", "/metrics",
    "/actuator", "/actuator/health", "/debug/pprof/", "/wp-json", "/readme.txt",
]

HINTS = [
    ("php", re.compile(r"php/?\d|X-Powered-By:\s*PHP", re.I)),
    ("apache", re.compile(r"apache/?\d|Apache-Coyote", re.I)),
    ("nginx", re.compile(r"\bnginx/?\d", re.I)),
    ("nextjs", re.compile(r"next\.js|x-powered-by:\s*next|__NEXT_DATA__|_next/static", re.I)),
    ("express", re.compile(r"x-powered-by:\s*express|etag.*express", re.I)),
    ("node", re.compile(r"node:internal|\bnode\.js\b", re.I)),
    ("django", re.compile(r"django|csrftoken|csrfmiddlewaretoken", re.I)),
    ("flask", re.compile(r"werkzeug|flask", re.I)),
    ("spring", re.compile(r"spring|whitelabel error|jsessionid|actuator", re.I)),
    ("tomcat", re.compile(r"tomcat|apache-coyote", re.I)),
    ("rails", re.compile(r"x-runtime|rails", re.I)),
    ("jenkins", re.compile(r"jenkins|X-Jenkins", re.I)),
    ("elasticsearch", re.compile(r"\"cluster_name\"|\"version\".*number", re.I)),
    ("docker", re.compile(r"docker|ApiVersion", re.I)),
    ("graphql", re.compile(r"graphql|__schema", re.I)),
]


def fetch(url, path, headers, impersonate, timeout, cookie):
    u = url.rstrip("/") + path
    h = dict(headers)
    if cookie:
        h.setdefault("Cookie", cookie)
    if creq is not None:
        kw = {"headers": h, "timeout": timeout, "allow_redirects": False}
        if impersonate:
            kw["impersonate"] = impersonate
        return creq.get(u, **kw)
    if rq is not None:
        return rq.get(u, headers=h, timeout=timeout, allow_redirects=False)
    raise RuntimeError("no HTTP client installed")


def load_cookie(path):
    if not path:
        return ""
    try:
        d = json.load(open(path, encoding="utf-8"))
        if isinstance(d, dict) and isinstance(d.get("cookies"), list):
            return "; ".join("%s=%s" % (c["name"], c["value"]) for c in d["cookies"] if "name" in c)
        if isinstance(d, dict):
            return "; ".join("%s=%s" % (k, v) for k, v in d.items())
    except Exception:
        pass
    return ""


def main():
    ap = argparse.ArgumentParser(description="Passive web-stack fingerprint probe")
    ap.add_argument("--url", required=True)
    ap.add_argument("--header", action="append", default=[])
    ap.add_argument("--cookie-jar", default="")
    ap.add_argument("--impersonate", default="chrome")
    ap.add_argument("--timeout", type=float, default=15.0)
    ap.add_argument("--max-path-bytes", type=int, default=1200)
    args = ap.parse_args()
    headers = {}
    for h in args.header:
        if ":" in h:
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()
    cookie = load_cookie(args.cookie_jar)
    out = {"url": args.url, "base": {}, "paths": [], "hints": []}
    texts = []
    for path in PATHS:
        try:
            r = fetch(args.url, path, headers, args.impersonate or None, args.timeout, cookie)
            body = (r.text or "")[:args.max_path_bytes]
            hdrs = {k: v for k, v in r.headers.items() if k.lower() in (
                "server", "x-powered-by", "x-nextjs-cache", "x-nextjs-matched-path", "via",
                "x-application-context", "x-jenkins", "content-type", "set-cookie", "location")}
            rec = {"path": path, "status": r.status_code, "len": len(r.text or ""), "headers": hdrs}
            if path == "/":
                out["base"] = rec
            elif 200 <= r.status_code < 400:
                rec["snippet"] = re.sub(r"\s+", " ", body)[:300]
            out["paths"].append(rec)
            texts.append(" ".join("%s: %s" % (k, v) for k, v in hdrs.items()) + " " + body)
        except Exception as e:
            out["paths"].append({"path": path, "error": str(e)})
    alltext = "\n".join(texts)
    out["hints"] = [name for name, rx in HINTS if rx.search(alltext)]
    print(json.dumps(out, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
