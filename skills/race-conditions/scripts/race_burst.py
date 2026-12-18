#!/usr/bin/env python3
"""Barrier-synchronized burst for race-condition probes.

Fires N identical (or per-index templated) requests at one endpoint started
together behind a barrier and prints every status/body excerpt so duplicate
side effects (two vouchers, double credit, two accepted redeems) are visible.

    race_burst.py --url https://t/api/orders/123/confirm --method POST \
      --body '{"action":"confirm"}' --n 12 --headers 'Cookie: session=...'
    race_burst.py --url-template 'https://t/api/redeem?coupon=ABC' --n 20

True single-packet/last-byte HTTP/2 sync needs a raw socket (see the
race-conditions skill); this thread burst is enough for most TOCTOU windows
and works through the task proxy. Bound --n <= 50; stop at 429/403.
"""
import argparse
import json
import sys
import threading
from concurrent.futures import ThreadPoolExecutor

try:
    from curl_cffi import requests as creq
except Exception:
    creq = None
try:
    import requests as rq
except Exception:
    rq = None


def main():
    ap = argparse.ArgumentParser(description="Barrier-synchronized race burst")
    ap.add_argument("--url", default="")
    ap.add_argument("--url-template", default="", help="URL with {i} placeholder (0-based index)")
    ap.add_argument("--method", default="POST")
    ap.add_argument("--body", default="")
    ap.add_argument("--headers", action="append", default=[])
    ap.add_argument("--n", type=int, default=12)
    ap.add_argument("--timeout", type=float, default=20.0)
    ap.add_argument("--impersonate", default="")
    ap.add_argument("--cookie-jar", default="")
    args = ap.parse_args()
    if not args.url and not args.url_template:
        ap.error("--url or --url-template required")
    n = max(1, min(args.n, 50))
    headers = {}
    for h in args.headers:
        if ":" in h:
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()
    if args.cookie_jar:
        try:
            with open(args.cookie_jar, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict) and isinstance(data.get("cookies"), list):
                headers.setdefault("Cookie", "; ".join("%s=%s" % (c["name"], c["value"]) for c in data["cookies"] if "name" in c))
            elif isinstance(data, dict):
                headers.setdefault("Cookie", "; ".join("%s=%s" % (k, v) for k, v in data.items()))
        except Exception:
            pass
    barrier = threading.Barrier(n)

    def one(i):
        url = args.url or args.url_template.replace("{i}", str(i))
        try:
            barrier.wait(timeout=10)
        except Exception:
            pass
        try:
            if creq is not None:
                kw = {"headers": headers, "timeout": args.timeout}
                if args.body:
                    kw["data"] = args.body
                if args.impersonate:
                    kw["impersonate"] = args.impersonate
                r = creq.request(args.method.upper(), url, **kw)
            elif rq is not None:
                r = rq.request(args.method.upper(), url, headers=headers, data=args.body or None, timeout=args.timeout)
            else:
                raise RuntimeError("no HTTP client installed")
            body = r.text or ""
            return {"i": i, "status": r.status_code, "len": len(body), "excerpt": body[:600]}
        except Exception as e:
            return {"i": i, "error": str(e)}

    with ThreadPoolExecutor(max_workers=n) as ex:
        results = list(ex.map(one, range(n)))
    for r in results:
        print(json.dumps(r, ensure_ascii=False))
    statuses = {}
    for r in results:
        statuses[str(r.get("status"))] = statuses.get(str(r.get("status")), 0) + 1
    print(json.dumps({"summary": {"n": n, "statuses": statuses}}), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
