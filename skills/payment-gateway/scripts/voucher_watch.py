#!/usr/bin/env python3
"""Generic realtime digital-goods/voucher watcher (generalised from the
bangjeff/gamestoreindonesia MITM watchers).

Polls one or more public order/feed endpoints, diffs against a persistent state
file, and emits events:
  - new:  a newly seen order (usually unpaid)
  - paid: an order that became paid / now carries a real voucher serial
Each event is printed as JSON and appended to an events JSONL; optional Telegram
push (env TG_BOT_TOKEN / TG_CHAT_ID) with Copy-SN + Redeem buttons.

Configurable per site because field names/placement differ:
  --url (repeatable) --query 'k=v&k=v' --header 'K: V'
  --id-fields invoiceNumber,invoiceId --status-fields status,orderStatus
  --sn-fields voucher,sn,serialNumber --product-fields productName,productDetail.productName
  --paid-values success,paid,berhasil,selesai --product-regex steam
  --placeholder-regex '^ref:'   (SN matching this is treated as not issued)

Read-only: never redeems or calls detail endpoints. Uses curl_cffi (browser TLS)
when available, honours Retry-After on 429/403. See payment-gateway skill.
"""
import argparse
import json
import os
import random
import re
import signal
import sys
import time
from urllib.parse import urlencode

try:
    from curl_cffi import requests as creq
except Exception:
    creq = None
try:
    import requests as rq
except Exception:
    rq = None

STOP = False


def _stop(_s, _f):
    global STOP
    STOP = True


signal.signal(signal.SIGTERM, _stop)
signal.signal(signal.SIGINT, _stop)


def log(m):
    print("[voucher_watch] " + m, file=sys.stderr, flush=True)


def lookup(obj, dotted):
    cur = obj
    for part in dotted.split("."):
        if isinstance(cur, dict):
            cur = cur.get(part)
        else:
            return None
        if cur is None:
            return None
    return cur


def first_field(row, fields):
    for f in fields:
        v = lookup(row, f)
        if v not in (None, "", [], {}):
            return v
    return None


def csv_list(s):
    return [x.strip() for x in (s or "").split(",") if x.strip()]


def load_state(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def save_state(path, st):
    tmp = path + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(st, f, ensure_ascii=False)
        os.replace(tmp, path)
    except Exception as e:
        log("state save failed: %s" % e)


def extract_rows(data):
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for k in ("data", "items", "records", "hydra:member", "rows", "result", "results", "orders"):
            if isinstance(data.get(k), list):
                return data[k]
        if isinstance(data.get("data"), dict):
            return extract_rows(data["data"])
        return [data]
    return []


def fetch(url, query, headers, impersonate, timeout, cookie):
    u = url + (("?" + query) if query and "?" not in url else ("&" + query if query else ""))
    h = dict(headers)
    if cookie:
        h.setdefault("Cookie", cookie)
    if creq is not None:
        kw = {"headers": h, "timeout": timeout, "allow_redirects": True}
        if impersonate:
            kw["impersonate"] = impersonate
        r = creq.get(u, **kw)
    elif rq is not None:
        r = rq.get(u, headers=h, timeout=timeout)
    else:
        raise RuntimeError("neither curl_cffi nor requests is installed")
    return r.status_code, r.headers, r.text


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


def tg_send(token, chat, text, buttons=None, timeout=20):
    if not token or not chat:
        return
    try:
        payload = {"chat_id": chat, "text": text, "parse_mode": "HTML", "disable_web_page_preview": "true"}
        if buttons:
            payload["reply_markup"] = json.dumps({"inline_keyboard": buttons})
        if creq is not None:
            creq.post("https://api.telegram.org/bot%s/sendMessage" % token, data=payload, timeout=timeout)
        elif rq is not None:
            rq.post("https://api.telegram.org/bot%s/sendMessage" % token, data=payload, timeout=timeout)
    except Exception as e:
        log("telegram send failed: %s" % e)


def main():
    ap = argparse.ArgumentParser(description="Generic realtime voucher/order watcher")
    ap.add_argument("--url", action="append", required=True, help="feed URL (repeatable; tried in order)")
    ap.add_argument("--query", default="", help="extra query string, e.g. 'page=1&limit=100'")
    ap.add_argument("--header", action="append", default=[], help="K: V (repeatable)")
    ap.add_argument("--cookie-jar", default="")
    ap.add_argument("--impersonate", default="chrome")
    ap.add_argument("--timeout", type=float, default=45.0)
    ap.add_argument("--interval", type=float, default=1.0)
    ap.add_argument("--polls", type=int, default=0, help="0 = forever")
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--state-file", default="/workspace/voucher_watch_state.json")
    ap.add_argument("--events-file", default="/workspace/voucher_watch_events.jsonl")
    ap.add_argument("--max-events-per-poll", type=int, default=20)
    ap.add_argument("--id-fields", default="invoiceNumber,invoiceId,invoice_number,invoice_id,invoice,orderId,order_id,id,txn_id")
    ap.add_argument("--status-fields", default="status,orderStatus,paymentStatus,payment_status,state")
    ap.add_argument("--sn-fields", default="voucher,sn,SN,serialNumber,serial_number,voucherCode,voucher_code,code,deliveredCode")
    ap.add_argument("--product-fields", default="productName,product_name,product,productDetail.productName,productDetail.productItemName,summary.summaryProduct.productTitle,variantName,itemName")
    ap.add_argument("--amount-fields", default="totalAmount,total_amount,amount,total,price")
    ap.add_argument("--paid-values", default="success,processing,paid,berhasil,sukses,selesai,settled,completed,ordercompleted,paymentpaid")
    ap.add_argument("--filter-regex", default="", help="only keep rows whose product matches this regex (e.g. steam)")
    ap.add_argument("--placeholder-regex", default=r"^\.?\s*ref\s*:|refid", help="SN matching this is not a real voucher yet")
    ap.add_argument("--telegram", action="store_true", help="send Telegram push (env TG_BOT_TOKEN/TG_CHAT_ID)")
    ap.add_argument("--redeem-url", default="https://store.steampowered.com/account/redeemwalletcode")
    ap.add_argument("--print-raw", action="store_true")
    args = ap.parse_args()

    headers = {}
    for h in args.header:
        if ":" in h:
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()
    if "User-Agent" not in headers:
        headers["User-Agent"] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    cookie = load_cookie(args.cookie_jar)
    paid_vals = {x.lower() for x in csv_list(args.paid_values)}
    ph_re = re.compile(args.placeholder_regex, re.I) if args.placeholder_regex else None
    prod_re = re.compile(args.filter_regex, re.I) if args.filter_regex else None
    id_fields, status_fields = csv_list(args.id_fields), csv_list(args.status_fields)
    sn_fields, product_fields, amount_fields = csv_list(args.sn_fields), csv_list(args.product_fields), csv_list(args.amount_fields)
    tg_token, tg_chat = os.environ.get("TG_BOT_TOKEN", ""), os.environ.get("TG_CHAT_ID", "")
    state = load_state(args.state_file)
    poll = 0
    while not STOP:
        poll += 1
        data = None
        for url in args.url:
            try:
                code, rh, text = fetch(url, args.query, headers, args.impersonate or None, args.timeout, cookie)
                if code in (429, 403):
                    ra = rh.get("Retry-After") or rh.get("retry-after") or "2"
                    try:
                        time.sleep(min(float(ra), 30)) if ra.replace('.', '', 1).isdigit() else time.sleep(2)
                    except Exception:
                        pass
                    log("HTTP %d on %s (backed off)" % (code, url))
                    continue
                if code >= 400:
                    log("HTTP %d on %s" % (code, url))
                    continue
                data = json.loads(text)
                break
            except Exception as e:
                log("fetch %s failed: %s" % (url, e))
        if data is None:
            if args.once or (args.polls and poll >= args.polls):
                break
            time.sleep(args.interval)
            continue
        rows = extract_rows(data)
        new_events = 0
        for row in rows:
            if not isinstance(row, dict):
                continue
            oid = first_field(row, id_fields)
            if oid is None or str(oid).strip() == "":
                continue
            oid = str(oid).strip()
            product = str(first_field(row, product_fields) or "").strip()
            if prod_re and not prod_re.search(product):
                continue
            status = str(first_field(row, status_fields) or "").strip()
            sn = str(first_field(row, sn_fields) or "").strip()
            if ph_re and sn and ph_re.search(sn):
                sn = ""
            paid = status.lower() in paid_vals or bool(sn and not (ph_re and ph_re.search(sn)))
            prev = state.get(oid)
            if prev is None:
                state[oid] = {"status": status, "paid": paid, "sn": sn, "product": product,
                              "amount": first_field(row, amount_fields), "first_seen": time.time(), "paid_notified": paid, "new_notified": True}
                ev = {"event": "new", "id": oid, "product": product, "status": status, "amount": first_field(row, amount_fields), "paid": paid, "sn": sn}
                print(json.dumps(ev, ensure_ascii=False), flush=True)
                append_event(args.events_file, ev)
                if args.telegram:
                    text = "<b>NEW ORDER</b>\nInvoice: <code>%s</code>\nProduct: %s\nStatus: %s\nAmount: %s" % (oid, product, status, ev["amount"])
                    tg_send(tg_token, tg_chat, text)
                new_events += 1
            else:
                prev_paid = bool(prev.get("paid"))
                prev_sn = prev.get("sn") or ""
                prev["status"] = status
                prev["product"] = product
                if sn:
                    prev["sn"] = sn
                if paid and not prev_paid:
                    prev["paid"] = True
                    ev = {"event": "paid", "id": oid, "product": product, "status": status, "amount": prev.get("amount"), "sn": sn or prev_sn}
                    print(json.dumps(ev, ensure_ascii=False), flush=True)
                    append_event(args.events_file, ev)
                    if args.telegram:
                        text = "<b>PAID — VOUCHER</b>\nInvoice: <code>%s</code>\nProduct: %s\nSN: <code>%s</code>" % (oid, product, ev["sn"])
                        buttons = [[{"text": "Copy SN", "copy_text": {"text": ev["sn"]}}]] if ev["sn"] else None
                        if ev["sn"] and args.redeem_url:
                            buttons[0].append({"text": "Redeem", "url": args.redeem_url})
                        tg_send(tg_token, tg_chat, text, buttons)
                    new_events += 1
                elif sn and sn != prev_sn:
                    # SN appeared without a paid transition
                    ev = {"event": "sn", "id": oid, "product": product, "status": status, "sn": sn}
                    print(json.dumps(ev, ensure_ascii=False), flush=True)
                    append_event(args.events_file, ev)
            if new_events >= args.max_events_per_poll:
                break
        save_state(args.state_file, state)
        log("poll %d rows=%d events=%d tracked=%d" % (poll, len(rows), new_events, len(state)))
        if args.once or (args.polls and poll >= args.polls):
            break
        time.sleep(args.interval)
    return 0


def append_event(path, ev):
    if not path:
        return
    try:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(ev, ensure_ascii=False) + "\n")
    except Exception as e:
        log("events write failed: %s" % e)


if __name__ == "__main__":
    sys.exit(main())
