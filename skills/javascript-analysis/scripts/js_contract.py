#!/usr/bin/env python3
"""
js_contract.py <JSDIR> [--out js_contract.json] [--base URL]

Turn recovered client code (bundles / source maps / pretty-printed files) into
one structured contract the planner and worker can act on:

  endpoints[]      normalized API paths + discovered URLs
  signing[]        http call sites, header names, crypto/signing hints
  secrets[]        classified candidates (candidate_secret vs public_by_design)
  websockets[]     ws/wss/socket.io/SSE URLs
  graphql[]        query/mutation operation names
  storage[]        localStorage/sessionStorage keys
  dependencies[]   package hints from source-map paths

JS literals are LEADS, never findings: a live verification is still required.
Stdlib only, reads local files, makes no network request.
"""
import argparse
import json
import math
import os
import re
import sys

MAX_FILE = 4 << 20
MAX_TOTAL = 64 << 20
MAX_HITS = 500

JS_EXT = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".json")
SKIP_DIR_NAMES = ("__pycache__", ".git")

API_PATH_RE = re.compile(r"""["'`](/[a-zA-Z0-9_\-.{}:]+(?:/[a-zA-Z0-9_\-.{}:]*)*)["'`]""")
FULL_URL_RE = re.compile(r"""["'`]((?:https?:)?//[^"'`\s]{4,200})["'`]""")
METHOD_CALL_RE = re.compile(
    r"\b(?:fetch|axios(?:\s*\.\s*(?:get|post|put|patch|delete|request))?|\.open|request|useQuery|useMutation)\s*\(\s*([^)]{0,160})",
    re.I,
)
HEADER_RE = re.compile(r"""["'`](x-[a-z0-9_-]{2,32}|authorization|x-csrf-token|x-requested-with)["'`]""", re.I)
CRYPTO_RE = re.compile(
    r"\b(CryptoJS\s*\.\s*[A-Za-z0-9_]+|createHmac|createCipheriv|createDecipheriv|subtle\s*\.\s*(?:sign|encrypt|decrypt|deriveKey)|hmac|md5|sha1|sha256|AES\.(?:encrypt|decrypt)|sm2|sm4)|sign\s*\(",
    re.I,
)
SIGN_HINT_RE = re.compile(r"(X-Sign\w*|X-Token|signature|timestamp|nonce|canonical|stringToSign|signStr)", re.I)
WS_RE = re.compile(r"""["'`](((?:ws|wss)://|/socket\.io|/sockjs|/ws\b)[^"'`\s]{0,180})["'`]""", re.I)
GQL_RE = re.compile(r"\b(query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)")
STORAGE_RE = re.compile(r"""(?:localStorage|sessionStorage)\.(?:getItem|setItem)\s*\(\s*["'`]([^"'`]{1,80})["'`]""")
ADMIN_PATH_RE = re.compile(r"""["'`](/(?:admin|internal|debug|staff|manage|backoffice)[a-zA-Z0-9_\-/]*)["'`]""", re.I)
PKG_PATH_RE = re.compile(r"node_modules/(?:\.pnpm/[^/]+/node_modules/)?((?:@[^/]+/)?[^/]+)(?:/package\.json|/)")
PUBLIC_KEY_PREFIXES = (
    "pk_", "pk_test_", "pk_live_", "AIza", "G-", "UA-", "rzp_test_", "sb_public_", "gtag", "MSApp",
)
SECRET_ASSIGN_RE = re.compile(
    r"""(?i)(?:const|let|var|this\.|window\.|\s)["']?([A-Za-z0-9_$.]*(?:secret|token|api[_-]?key|apikey|passwd|password|private[_-]?key|hmac[_-]?key|salt|sign[_-]?key|client[_-]?secret)[A-Za-z0-9_$.]*)["']?\s*[:=]\s*["'`]([^"'`\n]{6,200})["'`]"""
)
ENTROPY_RE = re.compile(r"""(?i)(?:key|secret|token|sign|hmac|iv|salt)["']?\s*[:=]\s*["'`]([A-Za-z0-9+/=_\-]{16,120})["'`]""")


def entropy(s):
    if not s:
        return 0.0
    freq = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = float(len(s))
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def normalize_path(p):
    p = p.split("?", 1)[0].split("#", 1)[0]
    p = re.sub(r"\$\{[^}]+\}", "{}", p)
    p = re.sub(r"/[0-9a-fA-F]{8,}(?=/|$)", "/{id}", p)
    p = re.sub(r"/\d+(?=/|$)", "/{id}", p)
    return p[:160]


def iter_files(root):
    total = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIR_NAMES]
        for fn in filenames:
            if not fn.lower().endswith(JS_EXT):
                continue
            path = os.path.join(dirpath, fn)
            try:
                st = os.stat(path)
            except OSError:
                continue
            if st.st_size > MAX_FILE:
                continue
            if total + st.st_size > MAX_TOTAL:
                return
            total += st.st_size
            yield path


def add_bucket(bucket, key, value):
    if len(bucket) >= MAX_HITS:
        return
    if value not in bucket:
        bucket[value] = key


def scan(root, base=""):
    base_host = re.sub(r"^https?://", "", base).split("/", 1)[0].lower() if base else ""
    endpoints, signing, secrets, websockets, graphql, storage, deps = {}, {}, {}, {}, {}, {}, {}
    files_scanned = 0
    for path in iter_files(root):
        try:
            text = open(path, "r", encoding="utf-8", errors="ignore").read()
        except OSError:
            continue
        files_scanned += 1
        rel = os.path.relpath(path, root)
        for i, line in enumerate(text.splitlines(), 1):
            for m in API_PATH_RE.finditer(line):
                p = normalize_path(m.group(1))
                if len(p) > 1 and not p.startswith("//") and not re.search(r"\.(?:js|css|png|jpg|svg|woff2?)$", p, re.I):
                    add_bucket(endpoints, f"{rel}:{i}", p)
            for m in FULL_URL_RE.finditer(line):
                u = m.group(1)
                if "localhost" in u or "127.0.0.1" in u or (base_host and base_host in u.lower()):
                    add_bucket(endpoints, f"{rel}:{i}", re.sub(r"^https?://", "//", u)[:160])
            for m in METHOD_CALL_RE.finditer(line):
                frag = m.group(1)[:160]
                if frag:
                    add_bucket(signing, f"{rel}:{i}", "http-call: " + frag.strip())
            for m in HEADER_RE.finditer(line):
                add_bucket(signing, f"{rel}:{i}", "header: " + m.group(1).lower())
            for m in CRYPTO_RE.finditer(line):
                add_bucket(signing, f"{rel}:{i}", "crypto: " + m.group(0)[:80])
            if SIGN_HINT_RE.search(line):
                add_bucket(signing, f"{rel}:{i}", "signing-hint: " + line.strip()[:160])
            for m in WS_RE.finditer(line):
                add_bucket(websockets, f"{rel}:{i}", m.group(1))
            for m in GQL_RE.finditer(line):
                add_bucket(graphql, f"{rel}:{i}", m.group(1) + " " + m.group(2))
            for m in STORAGE_RE.finditer(line):
                add_bucket(storage, f"{rel}:{i}", m.group(1))
            for m in ADMIN_PATH_RE.finditer(line):
                add_bucket(endpoints, f"{rel}:{i}", m.group(1))
        for m in SECRET_ASSIGN_RE.finditer(text):
            name, val = m.group(1), m.group(2)
            if val.startswith(("http://", "https://", "/", "{{", "${")):
                continue
            kind = "public_by_design" if any(val.startswith(p) for p in PUBLIC_KEY_PREFIXES) or "recaptcha" in name.lower() or "sitekey" in name.lower() else "candidate_secret"
            key = f"{kind}:{name}:{val[:24]}"
            if key not in secrets:
                secrets[key] = {"name": name, "value": val, "kind": kind, "where": rel}
        for m in ENTROPY_RE.finditer(text):
            val = m.group(1)
            if entropy(val) >= 4.0 and val not in ("undefined", "null"):
                kind = "public_by_design" if any(val.startswith(p) for p in PUBLIC_KEY_PREFIXES) else "candidate_secret"
                key = f"{kind}:entropy:{val[:24]}"
                if key not in secrets:
                    secrets[key] = {"name": "entropy-literal", "value": val, "kind": kind, "where": rel}
        for m in PKG_PATH_RE.finditer(text):
            pkg = m.group(1)
            if pkg and not pkg.startswith("."):
                deps.setdefault(pkg, rel)
    return {
        "endpoints": [{"path": k, "where": v} for k, v in endpoints.items()],
        "signing": [{"hint": k, "where": v} for k, v in signing.items()],
        "secrets": list(secrets.values()),
        "websockets": [{"url": k, "where": v} for k, v in websockets.items()],
        "graphql": [{"operation": k, "where": v} for k, v in graphql.items()],
        "storage": [{"key": k, "where": v} for k, v in storage.items()],
        "dependencies": [{"package": k, "where": v} for k, v in sorted(deps.items())],
        "files_scanned": files_scanned,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("jsdir")
    ap.add_argument("--out", default="js_contract.json")
    ap.add_argument("--base", default="")
    a = ap.parse_args()
    if not os.path.isdir(a.jsdir):
        print(f"[!] jsdir not found: {a.jsdir}", file=sys.stderr)
        return 2
    data = scan(a.jsdir, a.base)
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1)
    print("files=%d endpoints=%d signing=%d secrets=%d (candidate=%d public=%d) ws=%d gql=%d storage=%d deps=%d" % (
        data["files_scanned"], len(data["endpoints"]), len(data["signing"]),
        len(data["secrets"]), sum(1 for s in data["secrets"] if s["kind"] == "candidate_secret"),
        sum(1 for s in data["secrets"] if s["kind"] == "public_by_design"),
        len(data["websockets"]), len(data["graphql"]), len(data["storage"]), len(data["dependencies"])))
    print(f"→ {os.path.abspath(a.out)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
