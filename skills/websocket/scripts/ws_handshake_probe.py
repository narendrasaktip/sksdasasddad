#!/usr/bin/env python3
"""Engine.IO / WebSocket handshake bypass ladder for a 403/401/426 handshake.

One bounded ladder per host: Origin/Referer -> polling transports -> path
variants -> clearance cookie -> raw wss:// upgrade.  Stops at the first
transport that returns an Engine.IO open packet (0{"sid"...}) or HTTP 101.

Stdlib only.  Pacing is deliberately slow: between --delay and 2*--delay plus
jitter, and the ladder aborts as soon as the host answers 403 twice (edge ban:
stop, record the classification, use cloudflare-clearance / new egress).

Usage:
  python3 ws_handshake_probe.py --ws-base https://ws.target.tld \
      --origin https://target.tld --cookies /workspace/cookies.json \
      --out /workspace/ws_probe.json
"""
import argparse
import base64
import json
import os
import random
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")


def load_cookies(path):
    """Playwright JSON [{name,value}] or Netscape/key=value lines -> 'k=v; ...'."""
    if not path or not os.path.exists(path):
        return ""
    raw = open(path, errors="replace").read().strip()
    pairs = []
    try:
        data = json.loads(raw)
        if isinstance(data, list):
            pairs = [f"{c['name']}={c['value']}" for c in data if c.get("name")]
    except Exception:
        for line in raw.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) >= 7:
                pairs.append(f"{parts[5]}={parts[6]}")
            elif "=" in line:
                pairs.append(line)
    return "; ".join(pairs)


def headers_for(full, origin, cookie, referer):
    h = {"User-Agent": UA}
    if full:
        h.update({
            "Accept": "*/*",
            "Accept-Language": "id-ID,id;q=0.9,en;q=0.8",
            "Referer": referer,
            "Origin": origin,
        })
        if cookie:
            h["Cookie"] = cookie
    return h


def classify(status, headers, body):
    ray = headers.get("cf-ray") or headers.get("CF-RAY")
    if status == 403 and ray:
        return "edge-block (cf-ray present)"
    if status == 403:
        try:
            j = json.loads(body)
            if isinstance(j, dict):
                return "app-rule (%s)" % (j.get("error") or j.get("message") or list(j)[:3])
        except Exception:
            pass
        return "app-rule (no cf-ray, body %d B)" % len(body)
    if status in (401, 426):
        return "auth/upgrade-required"
    return ""


def http_probe(url, headers, timeout=20):
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read(4096).decode("utf-8", "replace")
            return r.status, dict(r.headers), body
    except urllib.error.HTTPError as e:
        body = e.read(4096).decode("utf-8", "replace")
        return e.code, dict(e.headers), body
    except Exception as e:
        return 0, {}, str(e)


def is_engine_open(status, body):
    return status == 200 and (body.startswith("0{") or '"sid"' in body[:200])


def ws_upgrade(host, path, origin, cookie, referer, timeout=15):
    """Raw wss:// handshake. Returns (status, headers, first_frame_bytes)."""
    port = 443
    ctx = ssl.create_default_context()
    key = base64.b64encode(os.urandom(16)).decode()
    sock = None
    try:
        raw = socket.create_connection((host, port), timeout=timeout)
        sock = ctx.wrap_socket(raw, server_hostname=host)
        hdrs = {
            "Host": host,
            "Upgrade": "websocket",
            "Connection": "Upgrade",
            "Sec-WebSocket-Key": key,
            "Sec-WebSocket-Version": "13",
            "Origin": origin,
            "Referer": referer,
            "User-Agent": UA,
        }
        if cookie:
            hdrs["Cookie"] = cookie
        req = "GET %s HTTP/1.1\r\n%s\r\n\r\n" % (
            path, "\r\n".join(f"{k}: {v}" for k, v in hdrs.items()))
        sock.sendall(req.encode())
        data = sock.recv(4096)
        head, _, rest = data.partition(b"\r\n\r\n")
        status = 0
        hdict = {}
        for i, line in enumerate(head.decode("latin1").split("\r\n")):
            if i == 0:
                try:
                    status = int(line.split()[1])
                except Exception:
                    pass
            elif ":" in line:
                k, v = line.split(":", 1)
                hdict[k.strip()] = v.strip()
        if status == 101:
            try:
                rest += sock.recv(2048)
            except Exception:
                pass
        return status, hdict, rest[:400]
    except Exception as e:
        return 0, {}, str(e).encode()
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ws-base", required=True, help="https://ws.target.tld")
    ap.add_argument("--origin", required=True, help="https://target.tld (site origin)")
    ap.add_argument("--cookies", default="", help="browser cookie export (optional)")
    ap.add_argument("--out", default="", help="write ladder results JSON here")
    ap.add_argument("--delay", type=float, default=1.5)
    args = ap.parse_args()

    base = args.ws_base.rstrip("/")
    origin = args.origin.rstrip("/")
    referer = origin + "/"
    host = urllib.parse.urlparse(base).hostname
    cookie = load_cookies(args.cookies)

    # (label, kind, path, query, full_headers, use_cookie)
    ladder = [
        ("poll EIO4 browser /ws/", "http", "/ws/", "EIO=4&transport=polling", True, True),
        ("poll EIO3 browser /ws/", "http", "/ws/", "EIO=3&transport=polling", True, True),
        ("poll EIO4 browser /socket.io/", "http", "/socket.io/", "EIO=4&transport=polling", True, True),
        ("poll EIO4 browser /", "http", "/", "EIO=4&transport=polling", True, True),
        ("wss upgrade /ws/ browser", "ws", "/ws/?EIO=4&transport=websocket", "", True, True),
        ("poll EIO4 minimal /ws/ (diagnostic)", "http", "/ws/", "EIO=4&transport=polling", False, False),
    ]

    results = []
    seen_403 = {}
    blocked = 0
    for label, kind, path, query, full, use_cookie in ladder:
        if kind == "http":
            url = f"{base}{path}?{query}"
            status, rh, body = http_probe(url, headers_for(full, origin, cookie if use_cookie else "", referer))
            ok = is_engine_open(status, body)
            note = classify(status, rh, body)
            preview = body[:160].replace("\n", " ")
        else:
            # path already carries the query for the WS upgrade line
            url = base + path
            status, rh, raw = ws_upgrade(host, path, origin, cookie if use_cookie else "", referer)
            ok = status == 101
            text = raw.decode("utf-8", "replace")
            note = classify(status, rh, text)
            preview = text[:160].replace("\n", " ")
        rec = {"label": label, "url": url, "status": status, "ok": ok,
               "note": note, "preview": preview,
               "cf_ray": rh.get("cf-ray") or rh.get("CF-RAY") or "",
               "content_length": rh.get("content-length", "")}
        results.append(rec)
        print(f"{'OK ' if ok else '.. '} {label}: {status} {note} | {preview[:80]}")
        if ok:
            break
        if status == 403:
            blocked += 1
            seen_403[note] = seen_403.get(note, 0) + 1
            if blocked >= 4 or seen_403[note] >= 2:
                print("[-] repeated 403 (%s): host is blocked for this egress; stop "
                      "the ladder (record one fact, use cloudflare-clearance or "
                      "change egress)." % note)
                break
        time.sleep(args.delay + random.random() * args.delay)

    if args.out:
        json.dump({"ws_base": base, "origin": origin, "cookies": bool(cookie),
                   "results": results}, open(args.out, "w"), indent=1)
    sys.exit(0 if any(r["ok"] for r in results) else 1)


if __name__ == "__main__":
    main()
