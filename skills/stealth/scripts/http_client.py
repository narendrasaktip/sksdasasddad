#!/usr/bin/env python3
"""Adaptive HTTP client for WAF/rate-limit-heavy targets.

One wrapper instead of hand-rolled curl loops: browser TLS/HTTP2 impersonation
(curl_cffi), persistent cookie jar (cf_clearance/session), automatic backoff on
403/429/503 respecting Retry-After with jitter, and optional X-Forwarded-For
rotation. The proxy environment (HTTP(S)_PROXY) is honoured as usual, so the
task's egress proxy and upstream rotation still apply.

    http_client.py --url https://target/path [--method POST] [--body '...']
                   [--header 'K: V']... [--impersonate chrome]
                   [--cookie-jar /workspace/cookies.json] [--save-cookies]
                   [--xff random] [--max-retries 4] [--backoff-base 1.0]
                   [--jitter 0.5] [--timeout 30]

Exit: 0 response obtained (2xx/3xx/4xx non-block), 1 still blocked after
retries, 2 usage/transport failure. Response body goes to stdout; status/retry
log lines go to stderr so a script can capture stdout cleanly.
"""
import argparse
import json
import os
import random
import sys
import time

try:
    from curl_cffi import requests as creq
except ImportError:  # pragma: no cover - image without curl_cffi
    creq = None

try:
    import requests as rq
except ImportError:
    rq = None

BLOCK_STATUS = {403, 429, 502, 503, 504}
CHALLENGE_MARKERS = ("just a moment", "cf-challenge", "challenge-platform", "cf_chl_opt")


def log(msg):
    print("[http_client] " + msg, file=sys.stderr, flush=True)


def load_jar(path):
    if not path or not os.path.exists(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            if "cookies" in data and isinstance(data["cookies"], list):
                return {c["name"]: c["value"] for c in data["cookies"] if "name" in c}
            return {str(k): str(v) for k, v in data.items()}
    except (OSError, ValueError) as e:
        log(f"cookie jar unreadable ({e})")
    return {}


def save_jar(path, jar):
    if not path:
        return
    try:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(jar, f, indent=1)
    except OSError as e:
        log(f"cookie jar save failed ({e})")


def absorb_set_cookie(resp, jar):
    """Minimal Set-Cookie parser: name=value; ignore attributes."""
    raw = None
    try:
        raw = resp.headers.get_list("set-cookie")  # curl_cffi / requests
    except (AttributeError, TypeError):
        raw = None
    if not raw:
        single = resp.headers.get("set-cookie")
        raw = [single] if single else []
    for line in raw:
        if not line:
            continue
        pair = line.split(";", 1)[0]
        if "=" in pair:
            name, value = pair.split("=", 1)
            name = name.strip()
            if name:
                jar[name] = value.strip()


def rand_ipv4():
    # Documentation-ish/random public-looking address; only used when the target
    # trusts X-Forwarded-For (the skill says to confirm the header is honoured).
    return f"{random.randint(1, 223)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}"


def retry_after_seconds(resp, default):
    v = resp.headers.get("Retry-After") if resp is not None else None
    if not v:
        return default
    try:
        return max(0.0, float(v))
    except (TypeError, ValueError):
        return default


def request_once(url, method, headers, body, jar, impersonate, timeout, proxy):
    h = dict(headers)
    if jar:
        h["Cookie"] = "; ".join(f"{k}={v}" for k, v in jar.items())
    if creq is not None:
        kwargs = {"headers": h, "timeout": timeout, "allow_redirects": True}
        if body is not None:
            kwargs["data"] = body
        if impersonate:
            kwargs["impersonate"] = impersonate
        if proxy:
            kwargs["proxies"] = {"http": proxy, "https": proxy}
        return creq.request(method, url, **kwargs)
    if rq is not None:
        log("curl_cffi unavailable: falling back to requests (TLS fingerprint is not browser-like)")
        kwargs = {"headers": h, "timeout": timeout, "allow_redirects": True}
        if body is not None:
            kwargs["data"] = body
        if proxy:
            kwargs["proxies"] = {"http": proxy, "https": proxy}
        return rq.request(method, url, **kwargs)
    raise RuntimeError("neither curl_cffi nor requests is installed")


def is_challenge(resp, text):
    if resp.status_code in (403, 503):
        low = text.lower()
        if any(m in low for m in CHALLENGE_MARKERS):
            return True
    return False


def main():
    ap = argparse.ArgumentParser(description="Adaptive browser-impersonating HTTP client")
    ap.add_argument("--url", required=True)
    ap.add_argument("--method", default="GET")
    ap.add_argument("--body")
    ap.add_argument("--body-file")
    ap.add_argument("--header", action="append", default=[], help="K: V (repeatable)")
    ap.add_argument("--impersonate", default="chrome")
    ap.add_argument("--proxy", default="")
    ap.add_argument("--cookie-jar", default="", help="JSON cookie file (load + save)")
    ap.add_argument("--save-cookies", action="store_true")
    ap.add_argument("--xff", choices=["", "random"], default="", help="random: rotate X-Forwarded-For per attempt")
    ap.add_argument("--max-retries", type=int, default=4)
    ap.add_argument("--backoff-base", type=float, default=1.0)
    ap.add_argument("--jitter", type=float, default=0.5)
    ap.add_argument("--timeout", type=float, default=30.0)
    ap.add_argument("--json", action="store_true", help="print a JSON summary (status/headers/body) instead of raw body")
    args = ap.parse_args()

    headers = {}
    for h in args.header:
        if ":" in h:
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()
    body = args.body
    if args.body_file:
        with open(args.body_file, "rb") as f:
            body = f.read()
    jar = load_jar(args.cookie_jar)

    last_resp = None
    last_text = ""
    attempt = 0
    while attempt <= args.max_retries:
        attempt += 1
        h = dict(headers)
        if args.xff == "random":
            h["X-Forwarded-For"] = rand_ipv4()
        try:
            resp = request_once(args.url, args.method, h, body, jar, args.impersonate or None, args.timeout, args.proxy or None)
            try:
                text = resp.text
            except (AttributeError, UnicodeDecodeError, ValueError):
                text = ""
        except Exception as e:  # noqa: BLE001 - network clients raise provider-specific errors
            log(f"attempt {attempt} transport error: {e}")
            if attempt > args.max_retries:
                return 2
            time.sleep(min(60.0, args.backoff_base * (2 ** (attempt - 1))) + random.uniform(0, args.jitter))
            continue

        absorb_set_cookie(resp, jar)
        last_resp, last_text = resp, text
        status = resp.status_code
        log(f"attempt {attempt} status={status} len={len(text)} xff={h.get('X-Forwarded-For', '-')}")

        blocked = status in BLOCK_STATUS or is_challenge(resp, text)
        if not blocked or attempt > args.max_retries:
            break
        delay = retry_after_seconds(resp, min(60.0, args.backoff_base * (2 ** (attempt - 1))))
        delay += random.uniform(0, args.jitter)
        log(f"blocked ({status}) — sleeping {delay:.2f}s before retry")
        time.sleep(delay)

    if jar:
        save_jar(args.cookie_jar, jar)

    if last_resp is None:
        return 2
    if args.json:
        out = {
            "status": last_resp.status_code,
            "headers": dict(last_resp.headers),
            "body": last_text,
            "attempts": attempt,
            "challenge": is_challenge(last_resp, last_text),
            "url": args.url,
        }
        print(json.dumps(out, ensure_ascii=False))
    else:
        sys.stdout.write(last_text)
    sys.stdout.flush()
    if last_resp.status_code in BLOCK_STATUS or is_challenge(last_resp, last_text):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
