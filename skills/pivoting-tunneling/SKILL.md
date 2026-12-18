---
name: pivoting-tunneling
description: "Pivoting and lateral movement testing: port forwarding (ssh -L/-R/-D), chisel, ligolo, socat, SOCKS proxies, internal service discovery from a foothold, and reachability proof."
---

# Pivoting & Tunneling

Companion to `network-penetration-testing`, `local-privesc` and `credential-dumping`. The finding is reachable internal service/data, not the tunnel itself. Keep every tunnel scoped and clean it up.

## Phase 1: map the foothold

- What can the foothold reach? `ip addr`, `ip route`, `cat /etc/hosts`, `ss -tulpn`/`netstat`, ARP/neighbours; firewall rules.
- Reachability tests with `curl`/`nc`/`timeout bash -c 'echo > /dev/tcp/host/port'`; record open internal services.
- Identify a usable channel: outbound TCP/80/443 (reverse), SSH, existing proxy, or a listener you can bind.

## Phase 2: build the tunnel (pick simplest)

| Situation | Method |
|---|---|
| SSH credential/session on pivot | `ssh -D 1080 user@pivot` (SOCKS), `-L local:target:port`, `-R` reverse |
| No SSH, outbound TCP only | `chisel client http://<pivot-listener>/... 0.0.0.0:8888:socks` / `ligolo-agent -connect pivot:11601` |
| Single TCP forward | `socat TCP-LISTEN:8080,fork,reuseaddr TCP:internal:80` or `ssh -L` |
| Web-only foothold | upload a minimal tunnel binary/script (one transfer, chmod in writable path) |

- Listener side: `chisel server --reverse --socks5`, `ligolo` proxy, or `socat`. Confirm the tunnel with `curl --proxy socks5h://127.0.0.1:1080 http://internal/`.
- Prefer SOCKS + `proxychains4` / `curl --proxy` so scanners can point at internal targets; limit concurrency.
- Record every host/port reachable through the pivot in facts; do not scan the whole internal range unless in scope.

## Phase 3: operate and prove

- For each internal service: fingerprint → use the matching class skill → prove with request/response/command output.
- Bind traffic where proxy captures; test bounds: no destructive internal scans; one host at a time.
- Keep session transcripts/credentials in the task; clean tunnels and uploaded files when done (or state persistence to operator).

## Worker checklist

- [ ] Foothold connectivity/route/hosts recorded
- [ ] Simplest tunnel chosen; verified with a request through it
- [ ] Internal hosts/ports bounded to scope; one host at a time
- [ ] Tunnel cleanup or persistence noted; no broad internal scan
- [ ] Findings proven via internal response, traffic/reproduction bound

## Penetration testing checklist

- [ ] Internal reachability mapped (routes, hosts, services)
- [ ] Tunnel works and is stable; egress channel confirmed
- [ ] Internal services fingerprinted with class skills
- [ ] Impact measured (internal data/service access) and scoped
- [ ] Evidence carries tunnel command/context and internal request/response
