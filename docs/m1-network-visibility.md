# Milestone 1: Network visibility (Suricata → Wazuh)

_Status: done on 2026-11-24. Detection was proven on 2026-11-23, and the clock problem was fixed with a lab time server on 2026-11-24._

## Test: Nmap scan from Kali (ATT&CK T1046, Network Service Discovery)

**Before the scan:**
- **Snapshot:** the victim was snapshotted in its clean state (`suricata-ready`).
- **No internet:** the NAT adapter was unplugged on both Kali and the victim.
- **Target confirmed at layer 2:** 192.168.56.30 answered Kali with `08:00:27:63:54:bf`. That's the MAC VirtualBox gave aegis-victim (`0800276354BF`).
- **Scope:** 192.168.56.30 only.

**Command (on Kali):**

```bash
sudo nmap -sS -sV -O -T4 192.168.56.30 -oN ~/nmap-victim-2026-11-23.txt
```

**What Nmap found:** 1 open port, 22/tcp (OpenSSH 9.6p1 Ubuntu). 999 ports closed. The scan took 15.5 seconds.

## What was detected

All 51 Suricata alerts reached Wazuh as rule 86601 (level 3), and the counts match exactly on the victim and the manager.

| Count | Suricata SID | Signature | Meaning |
|---|---|---|---|
| 5 | 2018489 | ET SCAN NMAP OS Detection Probe | Nmap `-O` |
| 1 | 2010937 | ET SCAN Suspicious inbound to mySQL port 3306 | Port scan |
| 1 | 2010939 | ET SCAN Suspicious inbound to PostgreSQL port 5432 | Port scan |
| 1 | 2010935 | ET SCAN Suspicious inbound to MSSQL port 1433 | Port scan |
| 1 | 2010936 | ET SCAN Suspicious inbound to Oracle SQL port 1521 | Port scan |
| 1 | 2002910 | ET SCAN Potential VNC Scan 5800-5820 | Port scan |
| 1 | 2001219 | ET SCAN Potential SSH Scan | Port scan |
| 1 | 2100366 | GPL ICMP PING *NIX | The one ping used to confirm the target |
| 34 | 2200025 | SURICATA ICMPv4 unknown code | **Noise:** a decoder event caused by Nmap's malformed OS-detection packets |
| 5 | 2200130 | SURICATA TCP wscale over maximum | **Noise:** a decoder event, same cause |

- **Signal vs noise:** 12 of the 51 alerts are signal. The 39 `SURICATA *` decoder events are noise, to tune later.
- **Dashboard view:** Threat Hunting with the search `rule.groups:suricata and not data.alert.signature:SURICATA*`. Columns: `data.src_ip`, `data.dest_port`, `data.alert.signature`, `data.alert.signature_id`. Screenshot: [screenshots/m1-suricata-nmap.png](screenshots/m1-suricata-nmap.png).
- **Time to detect (about 5 s):** using the Wazuh VM's clock, the scan started at about 16:59:50 UTC (Kali's 16:59:43 plus Kali's 7 s offset). The first ET SCAN alert was stored in Wazuh at 16:59:54.9 UTC.

## Finding: the clocks disagree

Each VM's clock was compared with the Wazuh VM's clock, using the `Date:` header from the dashboard's web server:

| VM | VM clock | Wazuh VM | Offset |
|---|---|---|---|
| aegis-victim | 17:18:15 | 17:18:40 | **25 s behind** (yet `timedatectl` says "synchronized: yes", from its last sync) |
| Kali | 17:18:39 | 17:18:46 | **7 s behind** |

**Likely cause:** live snapshots pause the VM, and with the NAT adapter unplugged, NTP can't correct the clock afterwards.

**Why it matters:** Suricata stamped the scan's alerts as if they happened *before* the scan started. A wrong timeline breaks correlation and the time-to-detect and time-to-close metrics.

**Fix (2026-11-24):** the Wazuh VM is now the lab's NTP server. It runs chrony, syncs to Canonical's NTP servers at stratum 3, serves `192.168.56.0/24`, and has `local stratum 10` as a fallback when the internet is unreachable. The victim and Kali use `systemd-timesyncd` with `NTP=192.168.56.105` and an empty `FallbackNTP=`.

**Checked after the fix:**

| VM | NTP server | Offset | Clock check against the Wazuh VM |
|---|---|---|---|
| aegis-victim | 192.168.56.105 | -0.4 ms | 15:45:21 = 15:45:21 |
| Kali | 192.168.56.105 | -1.8 ms | 15:45:57 = 15:45:57 |

`chronyc clients` on the Wazuh VM lists 192.168.56.30 and 192.168.56.40. Clocks now stay in sync with the NAT adapters unplugged. Snapshots taken while a VM is powered off are still preferred, because they don't pause the clock at all.

**Update (2026-11-28):** on Kali, this fix only lasted until its next reboot. The VirtualBox Guest Additions service declares a conflict with timesyncd, so systemd dropped timesyncd at every boot. It was found during milestone 2 (Kali was about 9 s slow) and fixed for good by masking the Guest Additions service. See [incidents/2026-11-28-kali-clock.md](incidents/2026-11-28-kali-clock.md). The victim was never affected.
