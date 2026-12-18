---
name: dns-zone
description: "DNS zone/recon testing: zone transfer (AXFR/IXFR), NS/SOA/records enumeration, wildcard and subdomain discovery, DNSSEC gaps, and DNS-based exfil/rebinding infrastructure checks."
---

# DNS Zone & Recon Testing

Companion to `amass-recon`, `bbot-recon`, `dns-rebinding` and `subdomain-takeover`. A finding needs the actual DNS data/behavior (zone dumped, wildcard exploitable, DNS-based takeover/exfil) — not just a query response.

## Phase 1: enumerate records

- `dig`/`host`/`nslookup`/`dnsx`: SOA, NS, MX, TXT (SPF/DMARC/verification), CNAME, A/AAAA, SRV, CAA, DNSSEC (DS/DNSKEY/RRSIG).
- Check AXFR/IXFR against every NS: `dig axfr @ns target.domain`; retry over TCP/port 53; note `dig` refusal vs partial.
- Subdomain enumeration via certificate transparency (`crt.sh`), wordlist (scope only), DNS Brute (`dnsx`), wildcard detection (`*.domain` response fingerprint).
- Check DNSSEC: signed zone but missing/invalid DS or algorithm downgrade; NSEC zone walking if NSEC (not NSEC3).

## Phase 2: attack checks

- Zone transfer success = full zone dump (all hosts, internal IPs, TXT secrets) — evidence: actual records.
- Dangling CNAME → takeover (see `subdomain-takeover`): prove by controlling the target service only in authorized flow, or show dangling provider response as inferred fact until claim test.
- Wildcard DNS: resolve random subdomain; if wildcard, inspect behavior and possible rebinding (`dns-rebinding`).
- DNS-based exfil/tunneling: check if outbound DNS to attacker domain is allowed (worker egress) for OOB; do not use third-party DNS without approval.
- Reverse DNS/PTR and IP neighbors: map shared hosting and sibling hosts in scope.

## Phase 3: prove

- Zone transfer: show the AXFR response records (hosts/IPs) and server that allowed it.
- Takeover: show CNAME target + provider response; do not claim without endpoint proof.
- Keep enumeration records in facts; dedupe; no huge dumps in evidence.

## Worker checklist

- [ ] SOA/NS/MX/TXT/CAA/DNSSEC recorded; NS list enumerated
- [ ] AXFR/IXFR tried against each NS (TCP); response recorded
- [ ] Subdomain/wildcard/DNSSEC checks done within scope
- [ ] Dangling CNAME/wildcard leads recorded; takeover only with proof
- [ ] `report_finding` only after concrete DNS data/behavior evidence

## Penetration testing checklist

- [ ] Zone transfer/IXFR tested on all nameservers
- [ ] Record types and DNSSEC gaps reviewed
- [ ] Subdomain enumeration + wildcard detection done
- [ ] Dangling CNAME / takeover leads verified per policy
- [ ] Evidence carries DNS command, response and impact
