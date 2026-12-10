# Milestone 2: Threat intelligence (MISP → Wazuh)

_Status: done on 2026-11-29. MISP was installed and filled from 2026-11-25 to 2026-11-27. The real-traffic test and the rule tuning were done on 2026-11-28._

**Goal:** Wazuh raises an alert when lab traffic involves an IP that MISP knows as an indicator, and it keeps doing so while the MISP VM is switched off.

## What was built

| Part | Where | Details |
|---|---|---|
| MISP 2.5.52 | soc-tools (192.168.56.20), Docker | Official misp-docker (commit `88e90bf`), version pinned. Only `redis`, `db`, `misp-core` and `misp-nginx` run. HTTPS only, published on `192.168.56.20:8443`. Setup notes: [tools-vm/misp](../tools-vm/misp/README.md) |
| Feeds | MISP | **Feodo IP Blocklist** (abuse.ch, botnet command-and-control IPs, event 437, auto-published) and **The Botvrij.eu Data** (about 435 OSINT events with threat actors and ATT&CK techniques). Both *Your organisation only* |
| Test indicator | MISP event 438 | `ip-dst 192.168.56.40` (the Kali VM), IDS flag on, published. Clearly labelled as a lab test |
| Warning lists | MISP | 9 lists of values that are never a reason to alert: public DNS resolvers, the top 10,000 websites, URL shorteners, "what's my IP" sites, known-good file hashes |
| Export | Wazuh-SOC | `misp-cdb-export` pulls MISP's IP indicators with a read-only API key and writes the CDB list `etc/lists/misp-ip` (2,076 entries). Daily systemd timer. Files: [wazuh/manager](../wazuh/manager/README.md) |
| Detection | Wazuh-SOC | Rules 100200–100205 check every Suricata record from the victim against the list |

## How it fits together

```
                  daily 01:00 UTC: HTTPS restSearch (certificate pinned, read-only key)
 MISP (soc-tools) ───────────────────────────────────────────────▶ misp-cdb-export (Wazuh-SOC)
                                                                         │ writes
                                                                         ▼
 aegis-victim: Suricata eve.json ──agent 002──▶ Wazuh analysisd ◀── CDB list etc/lists/misp-ip
                                                     │
                                                     ▼
                                 rules 100200–100205 → alerts at level 12, 10 or 5
```

**Why a list inside Wazuh instead of asking MISP for every alert:** the 16 GB laptop can't run MISP, Wazuh, the victim and Kali at the same time. With the indicators copied into Wazuh, detection works with soc-tools off. Live per-alert MISP lookups, with the full context of each indicator, come in milestone 4 (Shuffle).

## Security decisions

- **Least privilege:** the export uses the MISP user `wazuh-export@minisoc.test` with the *Read Only* role. Its API key is read-only, only accepted from 192.168.56.105, and expires on 2027-06-01. Creating an event with it returns HTTP 403. MISP's user list shows it has never logged in to the web interface; it only uses the API ([screenshot](screenshots/m2-misp-5-users.png)).
- **The key stays out of the script and the repo:** the script reads it at run time from `/etc/minisoc/misp-export.headers` on Wazuh (root only, mode 600).
- **TLS is checked, not switched off:** MISP uses a self-signed certificate with its IP address in the SAN. Wazuh verifies against a copy of it, after comparing its SHA-256 fingerprint with the recorded one.
- **The export fails safe:** if MISP can't be reached or returns something that doesn't look like a list of IPs, the old list stays. Wazuh is restarted only when the list changed. This was seen working for real on 2026-11-28 (test 4 below).
- **What gets exported:** only *published*, *IDS-flagged* `ip-src` and `ip-dst` attributes, with the warning lists applied: `{"returnFormat":"text","type":["ip-src","ip-dst"],"to_ids":1,"enforceWarninglist":1}`. Ranges become Wazuh's trailing-dot prefixes (`/24`, `/16`, `/8`; `/17`–`/23` split into `/24`s). IPv6 is skipped, because Wazuh's `address_match_key` documents IPv4 prefixes only.
- **Warning-list policy:** an enabled warning list means "these values are never a reason to alert". The private-range lists stay off (the lab's own test indicator is a private IP), and so do the cloud, VPN and scanner lists: attackers rent those addresses, and Feodo's own C2 list contains AWS and DigitalOcean IPs.
- **MISP hardening:** CVE-2026-54359 (an insecure default) mitigated with `Security.check_sec_fetch_site_header`; the misp-modules integrations are off; outgoing email is blocked; MISP is published on the lab address only. All six settings survived a restart (checked 2026-11-28).

## Alert levels (rules 100200–100205)

| Rule | Level | Matches | Why |
|---|---|---|---|
| 100200 / 100201 | 10 | Any Suricata record whose source / destination IP is on the list | The basic detection |
| 100202 | 12 | … and the record is a Suricata `alert` | Two independent signals on one event. The title keeps the signature name |
| 100203 | 5 | … and the record is `fileinfo` | It repeats the HTTP/SMB/FTP/SMTP record of the same transfer, in the reverse direction |
| 100204 | 5 | … and the record is a `flow` summary of an identified protocol (`app_proto` http, tls, ssh…) | That protocol's own record already alerted |
| 100205 | 10 | … unless `app_proto` is `failed` | The protocol wasn't identified (a raw reverse shell, for example), so the flow summary is the only record |

Each record's level comes from the record itself, not from the order in which a connection's records arrive: that order changed between two runs of the same test. Level 5 records stay searchable as context. Grouping a connection's alerts into one incident is the SOAR's job (milestone 4), using `flow_id` or the IP pair. The IRIS and Shuffle threshold is planned at level 10. Rule file: [misp_ioc_rules.xml](../wazuh/manager/rules/misp_ioc_rules.xml).

## Tests

### 1. Hand-made events (2026-11-27)

`wazuh-logtest` with four synthetic Suricata events:

| Event | Result |
|---|---|
| Victim → Kali flow | 100201, level 10 |
| Kali → victim SSH-scan alert | 100200, level 10 |
| Victim → 8.8.8.8 | No MISP rule (86600, level 0): 8.8.8.8 isn't on the list |
| Victim → 178.21.15.9 | 100201: matched through a `/24` prefix from a feed |

### 2. Real traffic (2026-11-28)

- **Lab:** Wazuh, the victim and Kali running; **soc-tools off**, so detection came from the copy of the list inside Wazuh.
- **Before the test:** victim snapshot `pre-5f-2026-11-28` (powered off); NAT adapters unplugged on the victim and Kali; 192.168.56.30 confirmed from Kali at layer 2 (`08:00:27:63:54:BF`, ARP only).
- **Two checks that mattered:**
  - Suricata's EVE log writes `flow`, `http`, `dns`, `tls`, `fileinfo` and other protocol records, not only `alert`. With alerts only, a plain connection to a bad IP would give the MISP rules nothing to match.
  - `eve.json` was empty at first. The boot-time log rotation (`copytruncate`) had emptied it, and Suricata needs about 3½ minutes to load its 53,593 rules, although systemd already reports it as `active`. A check of the file Suricata had open (`/proc/<pid>/fd`) ruled out a broken rotation.
- **Test:** Kali served a page with `python3 -m http.server 8080 --bind 192.168.56.40`; the victim ran `curl -s -m 5 http://192.168.56.40:8080/` at 00:17:42 UTC. **Correction (2026-12-09, found during the milestone 6 investigation):** this line said "once". The victim's shell history (rows 188 and 204) and Wazuh's alert archive show a **second run at 00:59:20 UTC** (Suricata flow `1702097876388695`, victim port 54854), after the rule tuning below; it raised 100201, 100202, 100203 and 100204, one alert each. The results in this section are from the first run.

**Result with the first two rules: 4 alerts, all level 10, all with the same `flow_id`:**

| Suricata record | Rule | Note |
|---|---|---|
| `alert` | 100201 | **ET HUNTING curl User-Agent to Dotted Quad** (SID 2034567, *Potentially Bad Traffic*, severity 2): curl talking to a bare IP address instead of a domain name, as download scripts in intrusions often do |
| `http` | 100201 | The GET request |
| `fileinfo` | 100200 | The returned page. Suricata records it in the server-to-client direction, so Kali is the *source* |
| `flow` | 100201 | The connection summary, 64 s later, after the TCP timeout |

- **Time to detect: about 2 s** (victim clock 00:17:42 → stored in Wazuh at 00:17:43.9).
- **No MISP alerts before the test**, so Kali's background traffic caused no false alarms.
- **Two independent signals:** the IOC match and the ET HUNTING signature fired on the same connection. Each is weak alone; together they deserve more trust, which is why rule 100202 gives the combination level 12.
- Screenshot: [m2-5f-misp-real-traffic.png](screenshots/m2-5f-misp-real-traffic.png).

### 3. Rule tuning (2026-11-28)

Four level-10 alerts for one connection is how alert fatigue starts, and the signature name was hidden in `data.alert.signature`. Rules 100202–100205 were added, then:

1. `wazuh-analysisd -t` passed.
2. `wazuh-logtest` with the 4 real events plus two synthetic copies of the flow record ([tests](../wazuh/manager/tests/README.md)): all 6 as expected.

   | Record | Rule | Level |
   |---|---|---|
   | alert | 100202, title "MISP IOC + Suricata signature: ET HUNTING curl User-Agent to Dotted Quad (…)" | 12 |
   | http | 100201 | 10 |
   | fileinfo | 100203 | 5 |
   | flow, `app_proto: http` | 100204 | 5 |
   | flow, `app_proto: failed` (synthetic, like a reverse shell) | 100205 | 10 |
   | flow, no `app_proto` (synthetic, like a scan probe) | 100201 | 10 |

3. Manager restarted, then a **live re-test** with the same single curl at 00:59:18 UTC: 100201 (10, http), 100203 (5, fileinfo), 100202 (12, alert, signature in the title), 100204 (5, flow, 64 s later). About 2 s to detect. Kali's log showed the same second as the victim's, which also confirmed the clock fix below.

The dashboard view shows both runs together: four level-10 alerts before the tuning, then 12, 10, 5 and 5 after it ([m2-5g-misp-levels-before-after.png](screenshots/m2-5g-misp-levels-before-after.png)).

### 4. The export failing safely (2026-11-28)

The daily export ran at 01:02:20 UTC while soc-tools was off. curl couldn't connect (`(7) Failed to connect to 192.168.56.20 port 8443`), the service exited with status 7, and the list wasn't touched. With MISP back up, a manual run at 23:25 UTC reported `no change (2076 entries)`.

## Findings along the way

- **Kali's clock wasn't syncing**, about 9 s slow. The VirtualBox guest tools' service declares a conflict with timesyncd, so the lab NTP fix from milestone 1 had silently stopped working after Kali's next reboot. Write-up: [incidents/2026-11-28-kali-clock.md](incidents/2026-11-28-kali-clock.md).
- **`active` doesn't mean capturing:** after a boot, Suricata needs about 3½ minutes before it writes anything. Before a test, check that `eve.json` is growing.
- **Wazuh hung at startup once** while two VMs booted together under Hyper-V. VM starts are now staggered. Write-up: [incidents/2026-11-27-wazuh-hang.md](incidents/2026-11-27-wazuh-hang.md).
- **Wazuh stores Suricata's `flow_id` as a decimal string** (`1702097876388695.000000`; Suricata writes an integer). Strip `.000000` before matching it against `eve.json` or other tools.

## MISP screenshots

| File | Shows |
|---|---|
| [m2-misp-1-events.png](screenshots/m2-misp-1-events.png) | The event list: feed events with threat actors and ATT&CK techniques, the Feodo event and the test event |
| [m2-misp-1b-feodo-event.png](screenshots/m2-misp-1b-feodo-event.png) | Feodo event 437: 5 indicators, published |
| [m2-misp-2-event-438.png](screenshots/m2-misp-2-event-438.png), [m2-misp-2b-event-438-attribute.png](screenshots/m2-misp-2b-event-438-attribute.png) | The test indicator, IDS flag on, published, *Your organisation only* |
| [m2-misp-3-feeds.png](screenshots/m2-misp-3-feeds.png) | The two enabled feeds; Feodo auto-publishes into event 437 |
| [m2-misp-4-warninglists.png](screenshots/m2-misp-4-warninglists.png) | The 9 enabled warning lists |
| [m2-misp-5-users.png](screenshots/m2-misp-5-users.png) | The Read Only service account: no web logins, last API access during the list refresh |
| [m2-misp-6-workers.png](screenshots/m2-misp-6-workers.png) | Background workers healthy, 1 per queue |

## Topics practised

Threat intelligence platforms and OSINT feeds, information-sharing scope (distribution levels), indicator quality and false-positive control (IDS flags, warning lists), matching indicators in a SIEM, alert tuning and prioritisation, log-source health, time synchronisation for correlation, and least privilege for service accounts. These are part of the security operations material in CompTIA CySA+ CS0-004.

## Still open

- ~~**Scans from a MISP IP** still give one level-10 alert per probed port (flow records without a protocol).~~ Done in milestone 7, scenario 2 (2026-12-10): probe records are level 5 (100206), one frequency rule raises a single scan alert (100207), and Suricata's decoder events are level 6 (100208). See [m7-scenarios.md](m7-scenarios.md#before-the-attack-one-alert-per-probed-port).
- **Tag event 438** (for example `tlp:clear` plus a lab-test tag); MISP warns that it has no tags or galaxy clusters.
- **Upgrade MISP to 2.5.53**, renew the export key before 2027-06-01, and rotate the admin password before MISP is used for anything beyond the lab.
