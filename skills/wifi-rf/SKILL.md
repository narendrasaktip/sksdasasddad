---
name: wifi-rf
description: "Wireless / RF security assessment (engagement with physical/RF scope): AP discovery, WPA/WPA2/WPA3 handshake capture, evil-twin/PMKID checks, client isolation and rogue AP detection, with authorized capture proof."
---

# Wireless / RF Security Assessment

Companion to `network-penetration-testing` and `active-directory`. Only with explicit wireless/physical authorization; RF work can disrupt clients — do not deauth/blast without approval. A finding is the recovered credential/handshake or the proven rogue/access path.

## Phase 1: discover and inventory

- Adapter in monitor mode (`iwconfig`, `airmon-ng start wlan0` or `iw dev wlan0 interface add mon0 type monitor`); verify monitor mode.
- `airodump-ng mon0` (or `iw dev scan`): list SSID/BSSID/channel/encryption (WPA/WPA2/WPA3, WPS), hidden SSIDs, signal, clients.
- Record authorized BSSIDs; exclude neighboring networks from the engagement.
- Map AP management (SSH/HTTPS) only if in scope.

## Phase 2: assess (bounded)

- WPA2 handshake capture: passive `airodump-ng -c CH -w cap`; deauth only with approval, otherwise wait for natural reconnect; PMKID passive (`hcxdumptool --pmkid`).
- Crack offline: `hashcat -m 22000 cap.hc22000 wordlist` (bounded; policy rules for wordlist).
- WPS: `wash -i mon0`; Pixie/Deb auth only after approval.
- Open/guest network: client isolation test, captive-portal bypass, VLAN/guest-to-internal reachability.
- Evil twin / rogue AP: only with operator approval and test client; do not broadcast SSID chaos.
- WPA3/enterprise: collect EAP identity; note downgrade/transition-mode risks; do not brute enterprise auth.

## Phase 3: prove and clean

- Recovered PSK/credential + offline crack output + handshake capture file hash; or proven client isolation bypass with internal resource response.
- Restore adapter managed mode; stop monitor; delete capture files if not needed (or record path/hash).
- Evidence: BSSID/channel/time, capture hash, crack result/access request-response.

## Worker checklist

- [ ] Wireless scope/approval confirmed; only target BSSIDs
- [ ] Monitor mode verified; capture files hashed/recorded
- [ ] Deauth/evil twin only with operator approval
- [ ] Offline crack bounded; handshake/PMKID evidence preserved
- [ ] Adapter restored; captures cleaned/recorded

## Penetration testing checklist

- [ ] AP/client inventory with encryption and WPS status
- [ ] Handshake/PMKID capture with proof
- [ ] Offline crack/credential recovery result measured
- [ ] Guest/isolation/rogue AP checks per approval
- [ ] Evidence carries BSSID, capture hash and access/crack proof
