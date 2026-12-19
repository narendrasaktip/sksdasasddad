#!/usr/bin/env python3
"""Measure a rate limit before trying to bypass it.

Sends a bounded sequence to one URL, records each status/timing and the
RateLimit / Retry-After headers, reports where the block starts and the
recommended safe pacing. Output is JSON on stdout so the agent can read it.

    ratelimit_probe.py --url https://target/api/ping --n 40 --delay 0.25
                       [--impersonate chrome] [--cookie-jar f.json]
                       [--xff random] [--header 'K: V']...
"""
import argparse
import json
import random
import sys
import time

try:
    from curl_cffi import requests as creq
except ImportError:
    creq = None
try:
    import requests as rq
except ImportError:
    rq = None

LIMIT_HEADERS = (
    "retry-after", "x-ratelimit-limit", "x-ratelimit-remaining", "x-ratelimit-reset",
    "ratelimit-limit", "ratelimit-remaining", "ratelimit-reset", "x-rate-limit",
)


def log(msg):
    print("[ratelimit_probe] " + msg, file=sys.stderr, flush=True)


def rand_ipv4():
    return f"{random.randint(1, 223)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}"


def main():
    ap = argparse.ArgumentParser(description="Rate-limit threshold/window probe")
    ap.add_argument("--url", required=True)
    ap.add_argument("--method", default="GET")
    ap.add_argument("--body")
    ap.add_argument("--header", action="append", default=[])
    ap.add_argument("--n", type=int, default=40)
    ap.add_argument("--delay", type=float, default=0.25, help="seconds between requests")
    ap.add_argument("--impersonate", default="chrome")
    ap.add_argument("--cookie-jar", default="")
    ap.add_argument("--xff", choices=["", "random"], default="")
    ap.add_argument("--timeout", type=float, default=20.0)
    args = ap.parse_args()

    headers = {}
    for h in args.header:
        if ":" in h:
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()
    jar = {}
    if args.cookie_jar:
        try:
            with open(args.cookie_jar, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict) and "cookies" in data and isinstance(data["cookies"], list):
                jar = {c["name"]: c["value"] for c in data["cookies"] if "name" in c}
            elif isinstance(data, dict):
                jar = dict(data)
        except (OSError, ValueError) as e:
            log(f"cookie jar unreadable ({e})")

    results = []
    blocked_first = None
    limit_headers = {}
    start = time.time()
    for i in range(1, args.n + 1):
        h = dict(headers)
        if jar:
            h["Cookie"] = "; ".join(f"{k}={v}" for k, v in jar.items())
        if args.xff == "random":
            h["X-Forwarded-For"] = rand_ipv4()
        t0 = time.time()
        status, text, resp = 0, "", None
        try:
            if creq is not None:
                kw = {"headers": h, "timeout": args.timeout}
                if args.body is not None:
                    kw["data"] = args.body
                if args.impersonate:
                    kw["impersonate"] = args.impersonate
                resp = creq.request(args.method, args.url, **kw)
            elif rq is not None:
                kw = {"headers": h, "timeout": args.timeout}
                if args.body is not None:
                    kw["data"] = args.body
                resp = rq.request(args.method, args.url, **kw)
            else:
                raise RuntimeError("no HTTP client installed (curl_cffi/requests)")
            status = resp.status_code
            try:
                text = resp.text or ""
            except (AttributeError, UnicodeDecodeError, ValueError):
                text = ""
            if not limit_headers:
                for k, v in resp.headers.items():
                    if k.lower() in LIMIT_HEADERS:
                        limit_headers[k.lower()] = v
        except Exception as e:  # noqa: BLE001 - network clients raise provider-specific errors
            text = str(e)
        dt = time.time() - t0
        blocked = status in (429, 503, 403) or any(m in text.lower() for m in ("rate limit", "too many requests", "slow down"))
        results.append({"i": i, "status": status, "ms": round(dt * 1000), "blocked": blocked})
        log(f"i={i} status={status} ms={int(dt * 1000)} blocked={blocked}")
        if blocked and blocked_first is None:
            blocked_first = {"i": i, "after_seconds": round(time.time() - start, 2), "status": status}
            # One more probe after the block to observe recovery only if a small number of requests remains.
        if status == 0:
            break
        if i < args.n:
            time.sleep(args.delay)

    total_time = round(time.time() - start, 2)
    ok = sum(1 for r in results if 200 <= r["status"] < 400 and not r["blocked"])
    summary = {
        "url": args.url,
        "requests": len(results),
        "ok": ok,
        "blocked_first": blocked_first,
        "limit_headers": limit_headers,
        "elapsed_seconds": total_time,
        "recommended_rps": (round(ok / total_time, 2) if total_time > 0 and ok else 0),
        "notes": [],
    }
    if blocked_first:
        summary["notes"].append(
            f"block observed at request {blocked_first['i']} (status {blocked_first['status']}); "
            f"use --delay >= {args.delay * blocked_first['i']:.2f}s or rotate identity"
        )
        if "retry-after" in limit_headers:
            summary["notes"].append(f"Retry-After={limit_headers['retry-after']} (wait that long before retrying)")
    else:
        summary["notes"].append(f"no block within {len(results)} requests at delay {args.delay:.2f}s (window may be larger)")
    print(json.dumps(summary, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
