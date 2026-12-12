# Milestone 8: Metrics

_Status: **done**, 2026-12-12, 16:38–17:45 UTC (19:38–20:45 Riyadh), with only Wazuh-SOC running. Every step is an entry in [status.md](status.md) (Next steps, item 23)._

**Goal:** a Wazuh dashboard for the SOC view, plus time to detect and time to close for each scenario of [milestone 7](m7-scenarios.md).

**What came out of it:**

| Where | What |
|---|---|
| [`metrics/`](../metrics/README.md) | The four scenarios' numbers under one set of definitions: [`scenario-metrics.csv`](../metrics/scenario-metrics.csv) (one row per scenario), [`detections.csv`](../metrics/detections.csv) (11 detection stages), three charts and the script that draws them |
| [`wazuh/dashboard/`](../wazuh/dashboard/README.md) | The Wazuh dashboard **MiniSOC - SOC view** and its four panels, exported as one importable file |

The phases, as planned: 8.1 numbers and definitions (no VMs), 8.2 the dashboard (Wazuh-SOC only), 8.3 an optional cross-check of the case times in IRIS, 8.4 this write-up. **8.3 was skipped** (decided 2026-12-12): it would only have replaced the four values marked "about" below, and it needed soc-tools, the VM that stalled in scenario 5.

## The numbers

| | S1 SSH brute force | S2 Port scan | S3 Malicious file | S5 Compromise + cron |
|---|---|---|---|---|
| ATT&CK | T1110 | T1046 | T1105 | T1110, T1078, T1053.003, T1071.001 |
| IRIS outcome | TP without impact, Medium | TP without impact, Low | TP without impact, Medium | **TP with impact, High** |
| **Time to detect** | 1.6 s | 0.4 s | **0.071 s** | 2.4 s |
| Attack → IRIS alert (lab replay gap) | 20 min | 16 min | 16 min | 13 min |
| **Time to respond** (IRIS alert → approved block) | 3 min 13 s | 1 min 52 s | 2 min 15 s | 1 min 32 s |
| Block duration (600 s set) | 599 s | 738 s | 600 s | 1,331 s |
| **Time to close** (IRIS alert → case closed) | 65 min | 28 min (about) | 30 min (about) | 73 min (about) |
| of which lost to lab problems | about 40 min | – | about 10 min | about 31 min |
| Time to close without them | about 25 min | 28 min | about 20 min | about 42 min |
| Alerts → level 10+ → block offers → cases | 157 → 33 → 1 → 1 | 1,123 → 19 → 2 (1 declined) → 1 | 6 → 4 → 2 (1 declined) → 1 | 51 → 25 → 2 (1 declined) → 1 |
| Hands-on time | 1 h 50 min | 1 h 26 min | 1 h 30 min | 2 h 5 min |

**Means over the four:** time to detect about **1.1 s**, time to respond about **2 min 13 s**, time to close about **49 min** (about **29 min** without the lab problems). With four lab incidents these illustrate the metrics; they are not statistics.

**Definitions** (in full in [metrics/README.md](../metrics/README.md)): time to detect runs from the attack script's UTC start to the first Wazuh alert at level 10 or more (the line for an IRIS alert). Time to respond runs from the first IRIS alert to the approved block (the Wazuh API call); the block itself follows within 0.4–2.7 s. Time to close runs from the first IRIS alert to the closed case. The replay gap between the Wazuh alert and the IRIS alert is not a SOC metric: the laptop cannot run the attack VMs and the tools VM together, so phase 2 replays the stored alerts. With enough RAM, the IRIS alert follows the Wazuh alert within about 2 s (measured in milestone 3 and in step 0 of milestone 7).

**Values that are not exact** (the CSV's `approx_fields` column names them): the close times of S2, S3 and S5 and S5's first IRIS alert are read to the minute; S1's first IRIS alert is Shuffle's first comment (a proxy); the lab-problem minutes are estimates; Wazuh alert times in the archive for S1 and S2 are to the second; Kali's clock ran about 0.8 s behind the victim's in S5.

## Charts

![Detection delay per stage](../metrics/charts/m8-detection-delays.png)

**Detection is fast where Wazuh reads a log in real time:** the crontab change raised its alert 0.047 s after the log line, the successful login 0.24 s after it. Suricata's alerts take 1–4 s (the agent reads `eve.json` in batches). The slow one is the port-scan correlation (193 s), because it is built on Suricata's flow records, which are only written when a flow times out. Values in [`detections.csv`](../metrics/detections.csv).

![Where the time went](../metrics/charts/m8-time-breakdown.png)

**Detection took seconds; the case took the minutes.** The approved response (blue) is the smallest part of every bar. The investigation, the removal and the write-up (orange) are the real work, and the grey parts are this laptop: the replay gap and three lab outages (scenario 1's rootcheck alert storm, scenario 3's Velociraptor FileFinder trap, scenario 5's vCPU stalls and VM reset).

![Where the 672 high alerts came from](../metrics/charts/m8-alert-volume.png)

**Half the high alerts were one false positive.** Of 672 alerts at level 10 or more (10 Dec 00:00 → 12 Dec 02:00 UTC), 338 were rule 521 on soc-tools (rootcheck reading Docker's container filesystems as a rootkit), 221 the laptop's Sysmon rules and 97 the lab detections. Rule 521 was fixed at its source on 2026-12-10 (rootcheck skips `/var/lib/docker/rootfs/`), not hidden with a filter.

The charts are drawn from the CSVs by [`metrics/charts/make_charts.py`](../metrics/charts/make_charts.py) (colour palette checked for colour-blind separation).

## The dashboard: MiniSOC - SOC view

![MiniSOC - SOC view](screenshots/m8-1-soc-view-dashboard.png)

| Panel | What it answers | For whom |
|---|---|---|
| Lab high alerts over time by ATT&CK tactic | When each attack happened and how far along the ATT&CK chain it got | Manager, shift handover |
| Containment actions (active response) | Every block and lift, to the millisecond, with the blocked IP | Responder, auditor |
| Incident metrics | Time to detect, respond and close per scenario (static: Shuffle and IRIS times are not in the Wazuh index) | Manager |
| High alerts by agent and rule | Where the alert volume comes from | Detection engineer (tuning) |

**How to read it:** four attacks are four bursts; only scenario 5's has several ATT&CK colours on top of the green, because it is the only one where the attacker got in and did something afterwards. All eight containment rows show `data.srcip` 192.168.56.40 (Kali): every block hit the attacker and nothing else. The dashboard stores its time window (10 Dec 13:00 → 12 Dec 02:00 UTC), so it always opens on the scenarios. Queries, import steps and the traps met while building it: [wazuh/dashboard/README.md](../wazuh/dashboard/README.md).

## Findings

1. **Detection is seconds; people and lab plumbing are the minutes.** Every scenario was detected within 2.4 s. Most of the time to close is investigation and write-up, plus the lab problems.
2. **Signal to noise: under 1 in 5 high alerts was an attack.** Half came from one rule on one machine. The fix belongs at the source (here a rootcheck exclusion); the dashboard's volume table is how it is found and how the fix is checked: the table's 338 are the same 338 the scenario 1 hunt counted on 10 Dec, so none came after the fix.
3. **The threat-intel rules carry no ATT&CK tag.** On the timeline, 66 alerts are "Not mapped": exactly rules 100200 (33), 100202 (21), 100201 (7) and 100205 (5). That is partly right: a MISP match says *who* (a known-bad IP), not *which technique*, so one fixed technique per rule would be wrong. 100201 (beacon flows to a listed IP) fits T1071 and is the candidate for a tag in milestone 9. New tags only apply to new alerts.
4. **The responder shows up as the attacker.** The *Impact* segment at 00:50 UTC on 12 Dec is rule 100301 (local account deleted, T1531 Account Access Removal): the guarded removal script deleting the attacker's account. The SIEM cannot tell who acted; the IRIS case timeline is the record of that.
5. **A metric needs one source.** The containment panel's millisecond times gave block durations of 599 / 738 / 600 / 1,331 s. The scenario write-ups had used `firewall-drop`'s own log for S2 and S3 (734 s and 601 s). For S2, the agent reported the lift 5 s after `firewall-drop` logged it, which fits the vCPU stalls. The CSV now uses the alerts for all four.
6. **Dashboards fail quietly.** Four traps, each caught by checking a number against a second source: an index field that exists but is always empty (`rule.mitre_tactics`), a toggle that switched itself off and hid the unmapped alerts, a text bucket that split the counts (100202 showed 5 instead of 21), and a time window that was not stored (`timeRestore: false`, seen only in the export).

## CySA+ CS0-004

| Topic | Where |
|---|---|
| Reporting and communication: KPIs (MTTD, MTTR), dashboards for different audiences | The numbers, the dashboard |
| Security operations: alert tuning and false-positive reduction | Chart 3, the volume panel, finding 2 |
| Attack frameworks: MITRE ATT&CK mapping and coverage gaps | The timeline panel, findings 3 and 4 |
| Incident response: containment and its timing | The containment panel, finding 5 |

## Handover to milestone 9

- Decide the ATT&CK tags for the threat-intel rules (100201 → T1071 is the candidate; leave the plain IP matches untagged).
- The laptop's Sysmon noise (61634, 61618, 92058, 92213) stays on the tuning backlog, before agent 001 joins the IRIS scope.
- The README landing page can use the dashboard screenshot and the three charts.
