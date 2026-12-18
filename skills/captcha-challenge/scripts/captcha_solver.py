#!/usr/bin/env python3
"""Optional external CAPTCHA solver client (operator-approved, key from env only).

Uses a paid solving service (2Captcha or CapSolver) ONLY when the engagement
authorises it and the operator provides the key out of band:
    export CAPTCHA_SOLVER_API_KEY=...            # required
    export CAPTCHA_SOLVER_PROVIDER=2captcha      # default; or capsolver
    [optional] export CAPTCHA_SOLVER_API_BASE=... # self-hosted/proxy base

Never hardcode a key in this file or put keys into target requests. The solver
key is sent only to the solver service. Prefer captcha_bypass.py and the
shared browser + ask_operator first.

    captcha_solver.py --type recaptcha-v2 --url https://t/login --sitekey 6Lc...
    captcha_solver.py --type recaptcha-v3 --url https://t/login --sitekey 6Lc... --action login
    captcha_solver.py --type turnstile --url https://t/login --sitekey 0x4...
    captcha_solver.py --type hcaptcha --url https://t/login --sitekey 10000000-...
    captcha_solver.py --type image --image /workspace/cap.png

Prints {"token": "..."} on stdout; errors to stderr with exit 2.
"""
import argparse
import base64
import json
import os
import sys
import time
import urllib.parse
import urllib.request

DEFAULT_BASES = {"2captcha": "https://2captcha.com", "capsolver": "https://api.capsolver.com"}


def post_json(url, payload, timeout=40):
    data = json.dumps(payload).encode()
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode())


def post_form(url, fields, timeout=40):
    data = urllib.parse.urlencode(fields).encode()
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/x-www-form-urlencoded"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode())


def solve_2captcha(base, key, kind, url, sitekey, action, image_path, timeout_s):
    if kind == "image":
        b = base64.b64encode(open(image_path, "rb").read()).decode()
        resp = post_form(base + "/in.php", {"key": key, "method": "base64", "body": b, "json": 1})
    else:
        method = {"recaptcha-v2": "userrecaptcha", "recaptcha-v3": "userrecaptcha",
                  "turnstile": "turnstile", "hcaptcha": "hcaptcha"}[kind]
        fields = {"key": key, "method": method, "googlekey": sitekey, "pageurl": url, "json": 1}
        if kind == "recaptcha-v3":
            fields["version"] = "v3"
            fields["action"] = action or "verify"
            fields["min_score"] = "0.5"
        resp = post_form(base + "/in.php", fields)
    if str(resp.get("status")) != "1":
        raise RuntimeError("2captcha submit failed: %s" % resp)
    req_id = resp["request"]
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        time.sleep(5)
        r = post_form(base + "/res.php", {"key": key, "action": "get", "id": req_id, "json": 1})
        if str(r.get("status")) == "1":
            return r["request"]
        if r.get("request") not in (None, "CAPCHA_NOT_READY"):
            raise RuntimeError("2captcha solve failed: %s" % r)
    raise RuntimeError("2captcha solve timed out after %ds" % timeout_s)


def solve_capsolver(base, key, kind, url, sitekey, action, image_path, timeout_s):
    if kind == "image":
        b = base64.b64encode(open(image_path, "rb").read()).decode()
        task = {"type": "ImageToTextTask", "body": b}
    else:
        tmap = {"recaptcha-v2": "ReCaptchaV2TaskProxyLess", "recaptcha-v3": "ReCaptchaV3TaskProxyLess",
                "turnstile": "TurnstileTaskProxyless", "hcaptcha": "HCaptchaTaskProxyLess"}
        task = {"type": tmap[kind], "websiteURL": url, "websiteKey": sitekey}
        if kind == "recaptcha-v3":
            task["pageAction"] = action or "verify"
            task["minScore"] = 0.5
    created = post_json(base + "/createTask", {"clientKey": key, "task": task})
    if created.get("errorId"):
        raise RuntimeError("capsolver createTask failed: %s" % created)
    tid = created.get("taskId")
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        time.sleep(5)
        r = post_json(base + "/getTaskResult", {"clientKey": key, "taskId": tid})
        if r.get("errorId"):
            raise RuntimeError("capsolver getTaskResult failed: %s" % r)
        if r.get("status") == "ready":
            sol = r.get("solution", {})
            return sol.get("gRecaptchaResponse") or sol.get("token") or sol.get("text")
    raise RuntimeError("capsolver solve timed out after %ds" % timeout_s)


def main():
    ap = argparse.ArgumentParser(description="External CAPTCHA solver client (operator-approved)")
    ap.add_argument("--type", choices=["recaptcha-v2", "recaptcha-v3", "turnstile", "hcaptcha", "image"], required=True)
    ap.add_argument("--url", default="")
    ap.add_argument("--sitekey", default="")
    ap.add_argument("--action", default="")
    ap.add_argument("--image", default="")
    ap.add_argument("--timeout", type=int, default=180)
    ap.add_argument("--provider", default=os.environ.get("CAPTCHA_SOLVER_PROVIDER", "2captcha"))
    args = ap.parse_args()

    key = os.environ.get("CAPTCHA_SOLVER_API_KEY", "").strip()
    if not key:
        print("CAPTCHA_SOLVER_API_KEY is not set; this external solver path is optional and needs an operator-provided key", file=sys.stderr)
        return 2
    if args.type == "image" and not args.image:
        print("--image is required for type image", file=sys.stderr)
        return 2
    if args.type != "image" and (not args.url or not args.sitekey):
        print("--url and --sitekey are required for %s" % args.type, file=sys.stderr)
        return 2
    provider = args.provider.lower()
    base = os.environ.get("CAPTCHA_SOLVER_API_BASE", "").rstrip("/") or DEFAULT_BASES.get(provider, "")
    if not base:
        print("unknown provider %q (use 2captcha or capsolver)" % provider, file=sys.stderr)
        return 2
    try:
        if provider == "2captcha":
            tok = solve_2captcha(base, key, args.type, args.url, args.sitekey, args.action, args.image, args.timeout)
        else:
            tok = solve_capsolver(base, key, args.type, args.url, args.sitekey, args.action, args.image, args.timeout)
    except Exception as e:
        print("solver error: %s" % e, file=sys.stderr)
        return 2
    print(json.dumps({"token": tok}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
