# Metrics (milestone 8)

The numbers of the four end-to-end scenarios of [milestone 7](../docs/m7-scenarios.md), measured the same way, so the scenarios can be compared.

| File | What it holds |
|---|---|
| [`scenario-metrics.csv`](scenario-metrics.csv) | One row per scenario: timestamps, the derived times (in seconds), the alert funnel, hands-on time. `approx_fields` names the values that are rounded or taken from a proxy |
| [`detections.csv`](detections.csv) | One row per detection stage: which rule, from which source, how long after the event it describes |
| [`charts/`](charts/) | Three charts drawn from these files by [`make_charts.py`](charts/make_charts.py): detection delay per stage, where the time went, where the high alerts came from. Shown and explained in [m8-metrics.md](../docs/m8-metrics.md) |

Every value comes from a record: the Wazuh alert archive, the attack scripts' UTC output, the IRIS alert and case times, the Wazuh API log and the agents' logs. The sources are cited in each scenario's section of [m7-scenarios.md](../docs/m7-scenarios.md) and in [status.md](../docs/status.md) (entries 7.11–7.48).

## Definitions

| Metric | From | To | Notes |
|---|---|---|---|
| **Time to detect (TTD)** | attack start (the attack script's UTC time) | first Wazuh alert at level 10 or more | Level 10 is the line for an IRIS alert and a Shuffle run |
| Stage detection delay | the event an alert describes (a log line, a file change, a network record) | that alert in Wazuh | In `detections.csv`; separates "how fast is the pipeline" from "when did the attacker do it" |
| **Phase gap** | first level-10 alert | first IRIS alert of the replay | **A lab artefact, not a SOC metric:** the laptop can't run the attack VMs and the tools VM together, so phase 2 replays the stored alerts (see [m7-scenarios.md](../docs/m7-scenarios.md)) |
| **Time to respond (TTR)** | first IRIS alert | block approved (the Wazuh API call) | Human approval inside Shuffle; the block itself takes about a second |
| Block duration | block added (rule 651) | block lifted (rule 652) | 600 s configured. Wazuh alert times to the millisecond, as the dashboard's *Containment actions* panel shows them; `firewall-drop`'s own log can be a few seconds earlier when the agent is slow (scenario 2: 5 s) |
| **Time to close (TTC)** | first IRIS alert | case closed in IRIS | Includes triage, containment, the Velociraptor investigation, removal and the write-up |
| Lab delay in TTC | | | Minutes lost to lab problems, not to the analysis (estimates; named in the notes) |
| End to end | first level-10 alert | case closed | Includes the phase gap |
| Alert funnel | all alerts of the attack in Wazuh → level 10+ (IRIS alerts) → block offers (approved, declined) → cases | | |

All times are UTC. Wazuh alert times in the archive are to the second where the table says so; everything else to the millisecond. The lab's clocks follow the Wazuh manager (chrony); Kali's clock ran about 0.8 s behind the victim's in scenario 5, so cross-host delays carry about ±1 s.

## Summary

| | 1 SSH brute force | 2 Port scan | 3 Malicious file | 5 Account compromise + cron |
|---|---|---|---|---|
| ATT&CK | T1110 | T1046 | T1105 | T1110, T1078, T1053.003, T1071.001 |
| Outcome (IRIS) | TP without impact, Medium | TP without impact, Low | TP without impact, Medium | **TP with impact, High** |
| **Time to detect** | 1.6 s | 0.4 s | **71 ms** | 2.4 s |
| Phase gap (lab) | 20 min | 16 min | 16 min | 13 min |
| **Time to respond** | 3 min 13 s | 1 min 52 s | 2 min 15 s | 1 min 32 s |
| Block duration (600 s set) | 599 s | 738 s | 600 s | 1,331 s |
| **Time to close** | 65 min | 28 min | 30 min | 73 min |
| of which lab problems | about 40 min (alert storm) | — | about 10 min (FileFinder trap) | about 31 min (vCPU stalls, VM reset) |
| Time to close without them | about 25 min | 28 min | about 20 min | about 42 min |
| End to end (incl. phase gap) | 85 min | 44 min | 46 min | 86 min |
| Alerts → level 10+ → offers → cases | 157 → 33 → 1 → 1 | 1,123 → 19 → 2 (1 declined) → 1 | 6 → 4 → 2 (1 declined) → 1 | 51 → 25 → 2 (1 declined) → 1 |
| Hands-on time | 1 h 50 min | 1 h 26 min | 1 h 30 min | 2 h 5 min |

**Means over the four scenarios:** time to detect about 1.1 s; time to respond about 2 min 13 s; time to close about 49 min, or about 29 min without the lab problems. With four samples these are indications, not statistics.

## Detection stages

| Scenario | Stage | Rule | Delay | Measured from |
|---|---|---|---|---|
| 1 | first alert (network) | 100202 | about 1.6 s | attack start |
| 1 | brute force (host) | 5763 | about 5.6 s | attack start |
| 2 | first alert (network) | 100202 | about 0.4 s | attack start |
| 2 | scan recognised | 100207 | 193 s | attack start (Suricata writes flow records only at the flow timeout) |
| 3 | file in Downloads (host) | 100400 | **0.071 s** | download start |
| 3 | download from a known-bad host (network) | 100202 | 3.6 s | download start |
| 5 | first alert (network) | 100200 | 2.4 s | attack start |
| 5 | brute force (host) | 5763 | 0.72 s | the 8th failed password |
| 5 | **successful login** | 40112 | **0.24 s** | `Accepted password` |
| 5 | **persistence** | 100312 | **0.047 s** | `crontab REPLACE` |
| 5 | C2 beacon (network) | 100202 | 1.0 s | Suricata's record |

**What the stages show:** host events that Wazuh reads in real time (file monitoring, `auth.log`) reach an alert in well under a second; Suricata's records take 1–4 s, because the agent reads `eve.json` in batches; and anything built on flow summaries waits for Suricata's flow timeout (minutes).

## How to read these numbers

- **Detection is fast; people and lab plumbing are the slow part.** Every scenario was detected within seconds. Most of the time to close is investigation and documentation, plus the lab problems named above.
- **The phase gap is a property of this laptop**, not of the design: with enough RAM for all VMs at once, the IRIS alert would follow the Wazuh alert within about 2 s (measured in milestone 3 and step 0 of milestone 7).
- **Time to respond is a human decision**, by design: nothing is blocked without an approval in Shuffle.
- **The block durations** show the vCPU stall problem found in scenario 5 (VirtualBox on Hyper-V not running a guest's second CPU); about 600 s is the normal value.
- In SOC reporting terms these are per-incident **MTTD**, **MTTR** (here: time to an approved containment) and **MTTC** (time to close); averages over four lab incidents only illustrate them.
