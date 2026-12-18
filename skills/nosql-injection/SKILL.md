---
name: nosql-injection
description: "NoSQL injection testing (MongoDB/Mongoose and similar): operator injection, auth bypass, error/boolean/time-based probing, $where/aggregation abuse, and data extraction proof."
---

# NoSQL Injection

Companion to `sqli` and `api-security`. A finding requires data the application did not intend to return (auth bypass, another tenant's document) — an operator causing a 500 is a lead only.

## Phase 1: identify the query sink

- Login/registration/search/forgot-password JSON bodies and query params backed by MongoDB
- Filters like `{"username": {"$ne": null}}`, `$gt`, `$regex`, `$or`, `$where`, `$expr`
- Query-string bracket parsing (`user[$ne]=x`, `user[$regex]=^a`), duplicated keys (`user=a&user=b`), JSON content types
- Aggregation endpoints where user input reaches `$match`/`$lookup`/`$function`

## Phase 2: probe

- Type confusion: string vs object (`{"$ne":""}`, `{"$gt":""}`, `{"$regex":"^.*$"}`) on password and token fields
- Boolean oracle: compare response length/status/body for true vs false `$regex` prefixes
- Time-based: `$where` with `sleep()` or expensive regex when supported; keep bounded
- Error-based: malformed operators/types to read the database error (Mongoose cast errors)
- Write/extraction: `$regex` blind extraction of password hash or token fields; stop at what the goal needs

## Phase 3: prove

- Show the injected document/field returned or the authentication bypassed, with the request and response
- Mark credentials/tokens actually retrieved; do not report a 500 as confirmed (record as inferred fact)

## Worker checklist

- [ ] Baseline request/response captured before the first payload
- [ ] Boolean/error/time probes compared against baseline
- [ ] Blind extraction bounded and written to a file
- [ ] Auth bypass verified by reading back a protected endpoint, not just login 200
- [ ] `report_finding` only after data actually returned or access actually bypassed

## Penetration testing checklist

- [ ] JSON body, query-string bracket and duplicate-key forms all tried
- [ ] `$ne`/`$gt`/`$regex`/`$where`/`$or` operator classes tried
- [ ] Mongoose cast/operator errors reviewed for leakage
- [ ] Impact escalated to cross-tenant data or admin access where in scope
- [ ] Evidence carries request, response, and extracted document
