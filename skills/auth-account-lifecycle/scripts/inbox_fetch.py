#!/usr/bin/env python3
"""Read email verification links / OTP codes from a mailbox you control.

Two modes:
  IMAP (own domain catch-all / platform mailbox the operator provided):
    inbox_fetch.py --mode imap --host imap.example.com --user reg@yourdomain.tld \
      --password-env IMAP_PASS --from 'noreply@target' --subject 'verify' --wait 120
  HTTP JSON inbox (temp-mail API / relay webhook that returns a message list):
    inbox_fetch.py --mode url --url 'https://api.mail.tm/messages' \
      --header 'Authorization: Bearer ...' --wait 120

Prints one JSON line per new message with extracted OTPs and links. Never use a
stranger's address; this is for a mailbox you control / the operator supplied.
"""
import argparse
import email
import imaplib
import json
import os
import re
import sys
import time
from email.header import decode_header, make_header

OTP_RE = re.compile(r"(?<!\d)(\d{4,8})(?!\d)")
URL_RE = re.compile(r"https?://[^\s\"'<>]+")


def log(m):
    print("[inbox_fetch] " + m, file=sys.stderr, flush=True)


def extract(text, patterns):
    out = {"otps": [], "links": []}
    for p in patterns or [OTP_RE, URL_RE]:
        for m in p.findall(text or ""):
            if isinstance(m, tuple):
                m = m[0]
            if re.match(r"^https?://", m):
                out["links"].append(m)
            elif m.isdigit():
                out["otps"].append(m)
    out["otps"] = list(dict.fromkeys(out["otps"]))
    out["links"] = list(dict.fromkeys(out["links"]))
    return out


def imap_poll(args, seen):
    pw = os.environ.get(args.password_env, "")
    if not pw:
        log("env %s is not set (IMAP password)" % args.password_env)
        return 2
    deadline = time.time() + max(0, args.wait)
    while True:
        try:
            M = imaplib.IMAP4_SSL(args.host) if args.ssl else imaplib.IMAP4(args.host)
            M.login(args.user, pw)
            M.select(args.mailbox, readonly=True)
            crit = []
            if args.from_contains:
                crit.append('FROM "%s"' % args.from_contains)
            if args.subject_contains:
                crit.append('SUBJECT "%s"' % args.subject_contains)
            typ, data = M.search(None, *(crit or ["ALL"]))
            ids = (data[0] or b"").split()
            for uid in ids[-args.limit:]:
                key = "imap:%s" % uid.decode()
                if key in seen:
                    continue
                _, msg_data = M.fetch(uid, "(RFC822)")
                raw = msg_data[0][1]
                msg = email.message_from_bytes(raw)
                subject = str(make_header(decode_header(msg.get("Subject", ""))))
                frm = msg.get("From", "")
                body = ""
                if msg.is_multipart():
                    for part in msg.walk():
                        if part.get_content_type() in ("text/plain", "text/html"):
                            try:
                                body += part.get_payload(decode=True).decode(part.get_content_charset() or "utf-8", "replace")
                            except Exception:
                                pass
                else:
                    try:
                        body = msg.get_payload(decode=True).decode(msg.get_content_charset() or "utf-8", "replace")
                    except Exception:
                        body = str(msg.get_payload())
                seen.add(key)
                ex = extract(subject + "\n" + body, args.extract_re)
                print(json.dumps({"key": key, "from": frm, "subject": subject, "date": msg.get("Date", ""),
                                  "otps": ex["otps"], "links": ex["links"],
                                  "body_excerpt": re.sub(r"\s+", " ", body)[:800]}, ensure_ascii=False), flush=True)
            M.logout()
        except Exception as e:
            log("imap poll error: %s" % e)
        if args.once or time.time() >= deadline:
            return 0
        time.sleep(args.interval)


def url_poll(args, seen):
    import urllib.request
    deadline = time.time() + max(0, args.wait)
    headers = {}
    for h in args.header or []:
        if ":" in h:
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()
    patterns = args.extract_re
    while True:
        try:
            req = urllib.request.Request(args.url, headers=headers)
            with urllib.request.urlopen(req, timeout=20) as r:
                data = json.loads(r.read().decode("utf-8", "replace"))
            recs = data
            if isinstance(data, dict):
                for k in ("hydra:member", "data", "messages", "items"):
                    if isinstance(data.get(k), list):
                        recs = data[k]
                        break
                else:
                    recs = [data]
            for i, rec in enumerate(recs if isinstance(recs, list) else []):
                key = str(rec.get(args.id_field)) if isinstance(rec, dict) and rec.get(args.id_field) else "idx:%s" % i
                if key in seen:
                    continue
                seen.add(key)
                text = json.dumps(rec, ensure_ascii=False) if isinstance(rec, dict) else str(rec)
                ex = extract(text, patterns)
                print(json.dumps({"key": key, "otps": ex["otps"], "links": ex["links"], "record": rec}, ensure_ascii=False), flush=True)
        except Exception as e:
            log("url poll error: %s" % e)
        if args.once or time.time() >= deadline:
            return 0
        time.sleep(args.interval)


def main():
    ap = argparse.ArgumentParser(description="Read verification OTP/link from a mailbox you control")
    ap.add_argument("--mode", choices=["imap", "url"], default="imap")
    # IMAP
    ap.add_argument("--host", default="")
    ap.add_argument("--user", default="")
    ap.add_argument("--password-env", default="IMAP_PASS")
    ap.add_argument("--mailbox", default="INBOX")
    ap.add_argument("--ssl", action="store_true", default=True, dest="ssl")
    ap.add_argument("--from-contains", default="")
    ap.add_argument("--subject-contains", default="")
    # URL
    ap.add_argument("--url", default="")
    ap.add_argument("--header", action="append", default=[])
    ap.add_argument("--id-field", default="id")
    # common
    ap.add_argument("--limit", type=int, default=5)
    ap.add_argument("--interval", type=float, default=3.0)
    ap.add_argument("--wait", type=int, default=120)
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--extract", action="append", default=[], help="regex to extract (repeatable)")
    args = ap.parse_args()
    args.extract_re = [re.compile(x) for x in args.extract] if args.extract else []
    seen = set()
    if args.mode == "imap":
        if not args.host or not args.user:
            ap.error("--host and --user required for imap mode")
        return imap_poll(args, seen)
    if not args.url:
        ap.error("--url required for url mode")
    return url_poll(args, seen)


if __name__ == "__main__":
    sys.exit(main())
