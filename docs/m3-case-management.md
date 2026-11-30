# Milestone 3: Case management (Wazuh → DFIR-IRIS)

_Status: done on 2026-12-01. DFIR-IRIS was installed and its accounts set up on 2026-11-30. The integration was tested, switched on and live-tested on 2026-12-01 (UTC: the evening of 2026-11-30), followed by a full analyst walk-through in IRIS._

**Goal:** a Wazuh alert that matters lands in a case-management tool by itself, with the affected machine, the indicator and the full alert attached. From there an analyst triages it, closes it with a reason, or escalates it into a case.

## What was built

| Part | Where | Details |
|---|---|---|
| DFIR-IRIS v2.4.29 | soc-tools (192.168.56.20), Docker | Official iris-web at tag `v2.4.29` (commit `340ce040`). Containers app, worker, db, rabbitmq and nginx, about 830 MB of RAM. HTTPS only, published on `192.168.56.20:9443`. Setup notes: [tools-vm/iris](../tools-vm/iris/README.md) |
| Accounts | IRIS | `administrator` (password changed after the first login), `msamman` (group Analysts) and the service account `wazuh-integration` (only the rights to read and write alerts) |
| Integration script | Wazuh-SOC | [`custom-iris.py`](../wazuh/manager/integrations/custom-iris.py), run by `wazuh-integratord` for every alert of level 10 and up. It decides whether the alert belongs in IRIS and turns it into an IRIS alert |
| `ossec.conf` | Wazuh-SOC | One `<integration>` block ([excerpt](../wazuh/manager/ossec.conf-iris-integration.excerpt.txt)) |
| Test alert | Repo | [`iris-misp-test-alert.json`](../wazuh/manager/tests/iris-misp-test-alert.json): the real milestone 2 Suricata alert record, wrapped as a Wazuh rule 100202 alert |

## How it fits together

```
 Logs from the lab machines ──agents 000/002/003──▶ Wazuh analysisd ──▶ alert (rule, level, agent)
                                                                              │ level ≥ 10
                                                                              ▼
                                              wazuh-integratord (runs as the wazuh service account)
                                                                              │ custom-iris.py:
                                                                              │  1. in scope? (lab agent, or a MISP match)
                                                                              │  2. severity from the level
                                                                              │  3. IOCs: IPs on Wazuh's MISP list
                                                                              │  4. asset: the reporting agent
                                                                              │  5. only validated values in IRIS fields
                                                                              ▼
                              HTTPS POST /alerts/add (certificate pinned, API key of wazuh-integration)
                                                                              ▼
                                         IRIS alert queue (soc-tools, 192.168.56.20:9443)
                                                                              │ analyst triage
                                              ┌───────────────────────────────┴──────────────────────────────┐
                              close with a resolution and a note                     escalate into a case: IOCs, assets,
                              (false positive, legitimate, …)                         timeline, tasks, notes, evidence
```

**Why IRIS gets *alerts*, not cases:** an alert is a signal; a case is an investigation someone owns. Opening a case for every level-10 alert would bury the real incidents. The analyst decides what deserves a case, and several related alerts can be merged into one.

## Which alerts go to IRIS

| Wazuh level | IRIS severity | Scope |
|---|---|---|
| 15 and up | Critical | Agents 000 (the manager), 002 (aegis-victim) and 003 (soc-tools), plus **every MISP match** whatever the agent |
| 12–14 | High | Same |
| 10–11 | Medium | Same |
| Below 10, or another agent | — | Logged as `skipped` in `integrations.log` |

**The laptop (agent 001) is left out for now.** Its Sysmon rules raise 40–130 level-10+ alerts a day, mostly rules 61634, 92058 and 92213, and all of them are noise. Sending them would teach the analyst to ignore the queue. They get tuned first; then agent 001 joins the scope.

**What the script fills in:**
- **Title and description** in plain words: the rule, agent, traffic or source IP, Suricata signature, and the Wazuh alert ID.
- **Tags:** `wazuh`, `rule-N`, `level-N` and `misp`.
- **IOCs:** only IPs that are on the MISP list, with TLP:AMBER and the tag `misp`.
- **Asset:** the reporting agent.
- **Event time:** in UTC. IRIS shows it without converting, so add 3 hours for Riyadh.
- **Source content:** the full Wazuh alert, so nothing is lost.

IPs come from Suricata's `src_ip`/`dest_ip` or from Wazuh's own decoders' `srcip`/`dstip` (sshd, syslog).

## Security decisions

- **Least privilege for the service account:** `wazuh-integration` is only in the IRIS group *Wazuh alert ingestion* (alerts_read, alerts_write). Its web login is refused, and it gets "Permission denied" on other parts of the API, such as the customer list.
- **The key stays out of the script and the repo:** it is read at run time from `/etc/minisoc/iris-api.key` on Wazuh (root:wazuh, mode 640). It was entered with `sudoedit` and never shown on screen.
- **TLS is checked, not switched off:** IRIS uses a self-signed certificate with its IP in the SAN. Wazuh verifies against a copy of it (`/etc/minisoc/iris-cert.pem`), after comparing its SHA-256 fingerprint with the recorded one.
- **Only validated values in IRIS fields:** IRIS 2.4.x has had stored-XSS bugs, and alert text can be chosen by an attacker (an SSH username in a failed login, for example). IPs are parsed as IP addresses; names are cut down to letters, digits, dots, dashes and underscores. A dry run with the username `fake<img src=x onerror=alert(1)>user` gave `fakeimgsrcxonerroralert1user`. The full alert under *Source content* is not cleaned, but IRIS shows it as plain text in a code viewer.
- **IRIS only on the lab network:** the compose override publishes nginx on `192.168.56.20:9443` only; the base file would publish it on every interface, including NAT.
- **The integration runs without extra rights:** `wazuh-integratord` runs as the `wazuh` service account, with only its own group (checked after the account fix below).
- **Secrets out of the published config:** [`iris.example.env`](../tools-vm/iris/iris.example.env) is the real `.env` with every password, secret, salt, key and token blanked. It was checked for long or random-looking values before it entered the repo.
- **RAM:** MISP's containers are stopped while IRIS runs. Detection doesn't need MISP running, because Wazuh checks its own copy of the indicator list.

## Tests

### 1. By hand, on replayed alerts (2026-11-30)

The script was run as the `wazuh` user on two stored alerts:

| Alert | Result |
|---|---|
| Rule 2502 (level 10), aegis-victim: repeated failed password | IRIS alert 1 |
| Rule 61634 (level 12), the laptop | `skipped` (not in scope) |

### 2. The MISP path (2026-12-01)

No MISP alert at level 10 or more had been stored since the levels were retuned. So the real milestone 2 Suricata alert record (aegis-victim running curl against Kali, 192.168.56.40:8080) was wrapped as a rule 100202, level 12 alert ([test alert](../wazuh/manager/tests/iris-misp-test-alert.json)) and given to the script as `wazuh`.

- **IRIS alert 2:** severity High, tags `wazuh, rule-100202, level-12, misp`, IOC `192.168.56.40` (`ip-dst`), asset aegis-victim.
- **TLP:** the alert page showed "-", but IRIS's API returned `ioc_tlp_id: 2` (AMBER), and the case's IOC tab later showed `tlp:amber`. It is stored; only the alert page doesn't display it.
- **Correlation for free:** IRIS's relationship graph linked alert 2 to alert 1 on its own, because both involve aegis-victim.

### 3. Live, end to end (2026-12-01)

After the `<integration>` block was added and the manager restarted, the laptop made 10 SSH attempts as a made-up user (`iris-test-nouser`) against soc-tools, with no password sent:

| Time (UTC) | What happened |
|---|---|
| 23:21:22 | First attempt from the laptop |
| 23:21:23 | sshd on soc-tools logs `Invalid user iris-test-nouser from 192.168.56.1` |
| 23:21:25 | Wazuh rule 5712 (level 10): *sshd: brute force trying to get access to the system. Non existent user* |
| 23:21:28 | IRIS alert 3 created |

- **3 s from detection to the IRIS queue, about 7 s end to end**, with no hand step.
- The alert says *From the log: source IP 192.168.56.1, user iris-test-nouser*: the attacker IP from `srcip`, added to the script that day.
- Wazuh had already mapped it to **MITRE ATT&CK T1110 Brute Force** (Credential Access) and to PCI DSS, NIST 800-53, HIPAA, GDPR and SOC 2 controls. The 8 log lines that made the frequency rule fire travel with the alert (`previous_output`).
- Rule 5712 fired once, not once per attempt: Wazuh doesn't repeat a frequency rule inside its time window.

## The analyst side: working the queue in IRIS

| Step | What was done | Why |
|---|---|---|
| Ownership | *Assign to me*, status *In progress* | Nobody works the same alert twice, and nothing waits unowned |
| Triage note | What happened, and the verdict | The next person (or an auditor) sees what was decided and why |
| Resolution | Alerts 1 and 3: **Legitimate**, alert 3 classified *Intrusion-Attempts: Login attempts*, then **Closed** | The rule was right, the activity was authorised: a benign true positive. Resolutions are what false-positive rates are counted from |
| Filter | Tag `misp` | Pulls the alerts that involve known-bad indicators out of a noisy queue |
| Escalation | Alert 2 → *Merge into a new case*, importing the IOC and the asset, with the alert as a timeline event | A threat-intel hit plus an IDS signature on one connection is what a Tier 1 analyst escalates |
| Case #2 | Owner, severity High, classification, asset compromise status **Unknown**, one timeline event linked to the asset and the IOC, a triage note, three tasks | Unknown is honest: we only know the host talked to a flagged IP. Confirming or clearing it is milestone 6 |
| Housekeeping | IRIS's demo case #1 **closed, not deleted** | Closed cases leave the queue but keep their records and audit trail |

**Case #2 stays open** on purpose. Its open tasks are the next milestones: *find the process on aegis-victim that made the request* (Velociraptor, milestone 6) and *if confirmed, block 192.168.56.40 on aegis-victim* (Wazuh active response, milestone 5).

## Findings along the way

- **The Wazuh service account was also the login account.** `wazuh-analysisd` and `wazuh-remoted` ran as the same `wazuh` user that had `sudo` and `lxd` (a known passwordless route to root). A parsing bug in those daemons would have handed an attacker the SIEM. Fixed on 2026-12-01: a personal admin account `msamman`, and `wazuh` reduced to a service account (no shell, password locked, only its own group). The new login was proven before the old one was locked, and the old login was then shown to be refused.
- **An old account from an earlier project** (`aegis-feed`, key-only, allowed to run one script as `wazuh`) was found during that account audit. It was disabled, not deleted: its sudo rule and SSH key are archived, so it can be restored.
- **Vulnerability detection filled the laptop's disk.** Its feed processing wrote about 1 GB a minute inside the Wazuh VM, which grew the snapshot difference disks to 116.6 GB and C: down to 38 GB free. It is off until it is re-enabled on purpose. Cleaning up the snapshots taught one more thing: VirtualBox only starts a snapshot merge if the host has more free space than the difference file it merges, even though the merge itself needed under 1 GB.
- **Browser extensions read case notes.** Grammarly was active in the IRIS note fields. It sends what you type to its own servers; in a real SOC that leaks incident details. Turn such extensions off for the case-management tool.

## Metrics

| Path | Time |
|---|---|
| Log line on the endpoint → Wazuh alert | about 2–3 s |
| Wazuh alert → IRIS alert | 3 s |
| First attack attempt → IRIS alert | about 7 s |

## IRIS screenshots

| File | Shows |
|---|---|
| [m3-iris-1-alert-list.png](screenshots/m3-iris-1-alert-list.png) | The alert queue with the MISP test alert (High) and the first hand test |
| [m3-iris-2-alert-general-info.png](screenshots/m3-iris-2-alert-general-info.png) | Source, source reference and event time of the MISP test alert |
| [m3-iris-3-alert-relationships.png](screenshots/m3-iris-3-alert-relationships.png) | IRIS linking alerts 1 and 2 through aegis-victim |
| [m3-iris-4-alert-iocs-assets.png](screenshots/m3-iris-4-alert-iocs-assets.png) | The IOC 192.168.56.40 and the asset aegis-victim, filled in by the script |
| [m3-iris-5-live-ssh-alert.png](screenshots/m3-iris-5-live-ssh-alert.png), [m3-iris-6-live-ssh-general-info.png](screenshots/m3-iris-6-live-ssh-general-info.png), [m3-iris-7-live-ssh-asset.png](screenshots/m3-iris-7-live-ssh-asset.png) | The live SSH test: alert 3, its timing (event 23:21:25, created 23:21:28) and asset soc-tools |
| [m3-iris-8-raw-alert-mitre.png](screenshots/m3-iris-8-raw-alert-mitre.png) | The raw Wazuh alert as plain text, with the MITRE T1110 mapping |
| [m3-iris-9-assign-status.png](screenshots/m3-iris-9-assign-status.png), [m3-iris-10-triage-note.png](screenshots/m3-iris-10-triage-note.png) | Assigning, setting the status, and the triage note |
| [m3-iris-11-filter-misp.png](screenshots/m3-iris-11-filter-misp.png) | Filtering the queue on the `misp` tag |
| [m3-iris-12-merge-to-case.png](screenshots/m3-iris-12-merge-to-case.png) | Escalating alert 2 into a new case, with the IOC and asset imported |
| [m3-iris-13-alerts-triaged.png](screenshots/m3-iris-13-alerts-triaged.png) | The queue afterwards: two alerts Legitimate and closed, one escalated |
| [m3-iris-14-case-summary.png](screenshots/m3-iris-14-case-summary.png) | Case #2: owner, severity, classification, the escalation note |
| [m3-iris-15-case-ioc-tlp-amber.png](screenshots/m3-iris-15-case-ioc-tlp-amber.png) | The case IOC with TLP:AMBER |
| [m3-iris-16-case-assets.png](screenshots/m3-iris-16-case-assets.png) | aegis-victim, compromise status Unknown, linked to the IOC |
| [m3-iris-17-case-timeline.png](screenshots/m3-iris-17-case-timeline.png), [m3-iris-18-timeline-event-links.png](screenshots/m3-iris-18-timeline-event-links.png) | The timeline event and its links to the asset and the IOC |
| [m3-iris-19-case-tasks.png](screenshots/m3-iris-19-case-tasks.png) | One task done, two open for milestones 5 and 6 |
| [m3-iris-20-case-notes.png](screenshots/m3-iris-20-case-notes.png) | The triage findings note |
| [m3-iris-21-case-graph.png](screenshots/m3-iris-21-case-graph.png) | The case graph: the IOC and the asset |
| [m3-iris-22-cases-list.png](screenshots/m3-iris-22-cases-list.png) | Demo case closed, case #2 open |

## Topics practised

Case management and the incident response process (detection and analysis, escalation, documentation), alert triage and true/false-positive classification, SIEM–SOAR-style integration over an API, least privilege for service accounts and privilege-escalation paths (`sudo`, `lxd`), input validation against stored XSS, certificate pinning, publishing configuration without secrets, software supply-chain records (image digests), and measuring time to detect. These are part of the security operations and incident response material in CompTIA CySA+ CS0-004.

## Still open

- **Alerts aren't queued while soc-tools is off.** The script logs `IRIS not reachable` and the alert stays in Wazuh only. Attack tests in milestone 7 run with soc-tools off to save RAM, so those alerts must be sent again, or IRIS must be running.
- **IRIS hardening:** login rate limiting in nginx (two login CVEs have no fix yet), the HSTS header typo, re-checking the stored-XSS advisories, and pinning `rabbitmq:3-management-alpine` to the digest in [versions.txt](../tools-vm/iris/versions.txt).
- **The laptop's Sysmon noise:** tune rules 61634, 92058 and 92213, then add agent 001 to the scope.
- **Cosmetic:** assets show as `None\aegis-victim` because no domain is sent, and the alert page doesn't display IOC TLP.
- **Test** that IRIS shows hand-made HTML in the raw alert as text.
