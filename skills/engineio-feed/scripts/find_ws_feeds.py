#!/usr/bin/env python3
"""Discover Engine.IO / Socket.IO / WebSocket feed endpoints from a site's
HTML and JS bundles, then optionally probe each candidate with the handshake
ladder (skills/websocket/scripts/ws_handshake_probe.py).

Stdlib only. Target-agnostic: no domain is hardcoded.

Usage:
  python3 find_ws_feeds.py --url https://target.tld
  python3 find_ws_feeds.py --url https://target.tld --probe --origin https://target.tld
"""
import argparse
import json
import os
import re
import subprocess
import sys
import urllib.parse
import urllib.request

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")

WS_URL_RE = re.compile(r"wss?://[a-zA-Z0-9._-]+(?::\d+)?(?:/[a-zA-Z0-9._~/%?=&:-]*)?")
PATH_HINT_RE = re.compile(r"""['"`](/(?:ws|socket\.io|sockjs|engine\.io)[a-zA-Z0-9._/-]*)[^'"`]*['"`]""")
EIO_RE = re.compile(r"EIO=\d|transport=(?:polling|websocket)|eio=\d")
SCRIPT_SRC_RE = re.compile(r"""<script[^>]+src=["']([^"']+)["']""", re.I)
LINK_JS_RE = re.compile(r"""["']([^"']+\.js)(?:\?[^"']*)?["']""")


def fetch(url, timeout=15):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read(3_000_000).decode("utf-8", "replace")
    except Exception:
        return ""


def candidates_from(text, base_url):
    out = set()
    for m in WS_URL_RE.findall(text):
        out.add(m.rstrip(".,;)"))
    for m in PATH_HINT_RE.findall(text):
        u = base_url.rstrip("/") + m
        out.add(u)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True, help="site URL, e.g. https://target.tld")
    ap.add_argument("--probe", action="store_true", help="run the handshake ladder on each candidate")
    ap.add_argument("--origin", default="", help="origin for probing (default: --url origin)")
    ap.add_argument("--cookies", default="")
    ap.add_argument("--delay", type=float, default=1.5)
    ap.add_argument("--out", default="")
    args = ap.parse_args()

    site = args.url.rstrip("/")
    parsed = urllib.parse.urlparse(site)
    origin = args.origin.rstrip("/") or f"{parsed.scheme}://{parsed.netloc}"
    host = parsed.netloc

    html = fetch(site)
    bundles = []
    for src in SCRIPT_SRC_RE.findall(html):
        bundles.append(urllib.parse.urljoin(site + "/", src))
    bundles = list(dict.fromkeys(bundles))[:8]

    found = set()
    found |= candidates_from(html, site)
    # common runtime-config files a SPA exposes
    for cfg in ("/__ENV.js", "/config.json", "/env.js", "/runtime.js", "/asset-manifest.json"):
        t = fetch(site + cfg)
        if t:
            found |= candidates_from(t, site)
            for js in LINK_JS_RE.findall(t)[:5]:
                bundles.append(urllib.parse.urljoin(site + "/", js))
    for b in list(dict.fromkeys(bundles))[:12]:
        text = fetch(b)
        if EIO_RE.search(text) or "socket.io" in text or "engine.io" in text:
            found |= candidates_from(text, site)

    # Engine.IO convention on the apex host + ws./realtime. subdomains
    for sub in ("ws", "realtime", "socket"):
        for path in ("/ws/?EIO=4&transport=polling", "/socket.io/?EIO=4&transport=polling"):
            found.add(f"https://{sub}.{host}{path}")
    found.add(f"{origin}/socket.io/?EIO=4&transport=polling")

    cands = sorted(found)
    print(f"[*] {len(cands)} candidate(s):")
    for c in cands:
        print("   ", c)

    results = []
    if args.probe:
        probe = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                             "..", "..", "websocket", "scripts", "ws_handshake_probe.py")
        probe = os.path.normpath(probe)
        for c in cands:
            base = c.split("?")[0]
            if "/ws" in base:
                ws_base = base.split("/ws")[0]
            elif "/socket.io" in base:
                ws_base = base.split("/socket.io")[0]
            else:
                ws_base = origin
            cmd = [sys.executable, probe, "--ws-base", ws_base, "--origin", origin,
                   "--delay", str(args.delay)]
            if args.cookies:
                cmd += ["--cookies", args.cookies]
            rc = subprocess.run(cmd).returncode
            results.append({"candidate": c, "ok": rc == 0})
            if rc == 0:
                break

    if args.out:
        json.dump({"site": site, "origin": origin, "candidates": cands,
                   "probes": results}, open(args.out, "w"), indent=1)


if __name__ == "__main__":
    main()
