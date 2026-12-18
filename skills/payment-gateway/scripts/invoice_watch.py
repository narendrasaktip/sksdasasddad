#!/usr/bin/env python3
"""Poll an invoice/audit-trail/order-status endpoint and print NEW records.

Designed for the rolling-window endpoints seen on Indonesian top-up brokers and
stores (e.g. `/v1/audit-trail?limit=1000`, `/api/v1/transactions/{code}/status`):
poll on an interval, dedupe by a stable id field, optionally extract invoice
codes / voucher serials with a regex, and emit JSON-lines for each new record.

    invoice_watch.py --url 'https://gwlite.host/v1/audit-trail?limit=1000' \
      --id-field id --extract 'BTK\\d{6}[A-Z0-9]{6}' --interval 10 --max-polls 30
    invoice_watch.py --url-template 'https://store/api/v1/transactions/{code}/status' \
      --codes-file codes.txt --interval 15 --extract '[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}'

Seen ids persist in --seen-file (JSON array) so a rerun continues where it left
off. Exit 0 clean; 2 transport/usage failure. Never parallel-poll one host.
"""
import argparse
import json
import os
import re
import sys
import time

try:
    from curl_cffi import requests as creq
except Exception:
    creq = None
try:
    import requests as rq
except Exception:
    rq = None


def log(m):
    print("[invoice_watch] " + m, file=sys.stderr, flush=True)


def load_seen(path):
    if not path or not os.path.exists(path):
        return set()
    try:
        with open(path, "r", encoding="utf-8") as f:
            return set(json.load(f))
    except Exception:
        return set()


def save_seen(path, seen):
    if not path:
        return
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(sorted(seen)[-5000:], f)
    except Exception as e:
        log("seen-file save failed: %s" % e)


def load_cookie(path):
    if not path or not os.path.exists(path):
        return ""
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict) and isinstance(data.get("cookies"), list):
            return "; ".join("%s=%s" % (c["name"], c["value"]) for c in data["cookies"] if "name" in c)
        if isinstance(data, dict):
            return "; ".join("%s=%s" % (k, v) for k, v in data.items())
    except Exception:
        pass
    return ""


def fetch(url, headers, impersonate, timeout):
    h = dict(headers)
    if creq is not None:
        kw = {"headers": h, "timeout": timeout}
        if impersonate:
            kw["impersonate"] = impersonate
        return creq.get(url, **kw)
    if rq is not None:
        return rq.get(url, headers=h, timeout=timeout)
    raise RuntimeError("neither curl_cffi nor requests is installed")


def extract_records(data, id_field):
    """Yield (key, record) from a JSON doc (list, data[], records[], or object)."""
    recs = data
    if isinstance(data, dict):
        for k in ("data", "records", "items", "order", "orders"):
            if isinstance(data.get(k), list):
                recs = data[k]
                break
        else:
            recs = [data]
    if not isinstance(recs, list):
        recs = [recs]
    for i, rec in enumerate(recs):
        if isinstance(rec, dict) and id_field and rec.get(id_field) is not None:
            key = "%s:%s" % (id_field, rec.get(id_field))
        else:
            key = json.dumps(rec, sort_keys=True)[:200] if isinstance(rec, (dict, list)) else str(rec)[:200]
        yield key, rec


def main():
    ap = argparse.ArgumentParser(description="Poll invoice/audit-trail/order status and emit new records")
    ap.add_argument("--url", default="", help="URL to poll (JSON response)")
    ap.add_argument("--url-template", default="", help="URL with {code} placeholder (use with --codes-file)")
    ap.add_argument("--codes-file", default="", help="one invoice/order code per line")
    ap.add_argument("--id-field", default="id", help="record field used for dedup (default id)")
    ap.add_argument("--interval", type=float, default=10.0)
    ap.add_argument("--max-polls", type=int, default=30, help="0 = forever")
    ap.add_argument("--once", action="store_true", help="one pass then exit")
    ap.add_argument("--extract", action="append", default=[], help="regex to extract codes/serials (repeatable)")
    ap.add_argument("--seen-file", default="/workspace/invoice_watch_seen.json")
    ap.add_argument("--cookie-jar", default="")
    ap.add_argument("--header", action="append", default=[])
    ap.add_argument("--impersonate", default="chrome")
    ap.add_argument("--timeout", type=float, default=25.0)
    args = ap.parse_args()

    if not args.url and not (args.url_template and args.codes_file):
        ap.error("either --url or --url-template + --codes-file is required")
    headers = {}
    for h in args.header:
        if ":" in h:
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()
    ck = load_cookie(args.cookie_jar)
    if ck:
        headers["Cookie"] = ck
    codes = []
    if args.codes_file:
        with open(args.codes_file, "r", encoding="utf-8") as f:
            codes = [ln.strip() for ln in f if ln.strip()]
    seen = load_seen(args.seen_file)
    regexes = [re.compile(rx) for rx in args.extract]

    poll = 0
    exit_code = 0
    while True:
        poll += 1
        urls = [args.url] if args.url else []
        if args.url_template:
            urls = [args.url_template.replace("{code}", c) for c in codes]
        for url in urls:
            try:
                resp = fetch(url, headers, args.impersonate or None, args.timeout)
                text = resp.text or ""
                if resp.status_code in (401, 403, 429):
                    log("poll %d %s -> HTTP %d (backing off; stop if repeated)" % (poll, url, resp.status_code))
                try:
                    data = json.loads(text)
                    records = list(extract_records(data, args.id_field))
                except Exception:
                    records = [(hashlib_key(text), {"raw": text[:2000]})]
            except Exception as e:
                log("poll %d %s transport error: %s" % (poll, url, e))
                exit_code = 2
                continue
            for key, rec in records:
                if key in seen:
                    continue
                seen.add(key)
                rec_text = rec if isinstance(rec, str) else json.dumps(rec, ensure_ascii=False)
                matches = []
                for rx in regexes:
                    matches.extend(m for m in rx.findall(rec_text) if isinstance(m, str))
                out = {"poll": poll, "url": url, "key": key, "matches": matches, "record": rec}
                print(json.dumps(out, ensure_ascii=False), flush=True)
        save_seen(args.seen_file, seen)
        if args.once or (args.max_polls > 0 and poll >= args.max_polls):
            break
        time.sleep(args.interval)
    return exit_code


def hashlib_key(text):
    import hashlib
    return "sha:" + hashlib.sha256(text.encode()).hexdigest()[:16]


if __name__ == "__main__":
    sys.exit(main())
