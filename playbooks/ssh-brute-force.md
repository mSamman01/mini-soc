# Playbook: SSH brute force against a lab host

_Mini SOC, milestone 7 scenario 1. Tools: Wazuh (with Suricata and the MISP indicator list), DFIR-IRIS, Shuffle (`minisoc-enrich`), Velociraptor. Tested 2026-12-10: [docs/m7-scenarios.md](../docs/m7-scenarios.md#scenario-1-ssh-brute-force-from-kali)._

## When this playbook starts

Alerts of level 10 or more from one source against one lab host, within a minute or two:

| Rule | What it means |
|---|---|
| 5712 | sshd: brute force with **usernames that don't exist** |
| 5763 | sshd: brute force against **real accounts** |
| 5551 | PAM: multiple failed logins in a short time |
| 100202 | Suricata signature (`ET SCAN Potential SSH Scan`, `ET SCAN LibSSH Based Frequent SSH Connections`) from an IP on the MISP list |
| 100200 | Suricata SSH record from an IP on the MISP list |

**If rule 40112 (failures followed by a success) or 5715 (SSH login accepted) appears for the same source, treat it as a possible compromise:** set the case to High and go to step 4 at once.

## 1. Triage (IRIS, about 3 minutes)

1. **Alerts → filter Status: New.** Group the burst: same source IP, same target, same minute. One brute force produced 33 alerts on 2026-12-10.
2. Open one alert and read **Shuffle's enrichment comment**: assessment, `complete`, and what MISP, VirusTotal and AbuseIPDB said. Lab IPs are checked against MISP only; `complete: no` means a source didn't answer, so "none" is "unknown".
3. Answer three questions before acting:
   - Is the source one of the lab's own machines (.1 laptop, .20 soc-tools, .105 Wazuh)? Then it's an admin mistake, not an attack, and Shuffle will never offer a block for it.
   - Which accounts were tried: made-up names (5710/5712) or real ones (5760/5763)? Real accounts raise the stakes.
   - Is there **any success** (5715, 40112)?

## 2. Contain (Shuffle, about 1 minute)

Follow [contain-attacking-ip.md](contain-attacking-ip.md), sections 2 and 3: approve the 10-minute block from the WAITING `minisoc-enrich` run, write a note a colleague will understand, then check rule 651 (blocked) and, 600 s later, 652 (lifted). One approval covers the whole burst.

## 3. Scope (Wazuh, about 2 minutes)

On Wazuh-SOC, with the read-only hunt script (routine in `docs/status.md`):

```bash
sudo /var/ossec/framework/python/bin/python3 alert-archive-grep.py '192\.168\.56\.40' --since 2026-12-10
```

Note the first and last alert, the totals by rule and by agent, and the level-10+ count (it should match the number of IRIS alerts). Look specifically for 5715 and 40112.

## 4. Investigate the host (Velociraptor, about 5 minutes)

**Question:** *did any login from the source succeed, and is anything from it still on the host?*

1. New collection on the host's client: **`Linux.Sys.LastUserLogin`** (every successful interactive login in `wtmp`, with its source) and **`Linux.Network.NetstatEnriched`** (current sockets with their process). Don't log in to the host first: your own login would be in the evidence.
2. In the collection's **Notebook**, summarise every login by source, so the answer covers all rows and not just the first page:

```sql
SELECT login_IpAddr, login_User, count() AS Logins,
       min(item=str(str=login_time)) AS FirstLogin,
       max(item=str(str=login_time)) AS LastLogin
FROM source(artifact="Linux.Sys.LastUserLogin")
GROUP BY login_IpAddr, login_User
```

3. **No row for the source, and no socket to it:** the attack failed. **A row for the source:** it's a compromise. Follow [investigate-endpoint-velociraptor.md](investigate-endpoint-velociraptor.md) in full (history, accounts, persistence), and change the password of the account that was used.

## 5. Case and closure (IRIS, about 10 minutes)

1. **Merge the burst into one case**, importing the IOC (the source IP) and the asset. **IRIS 2.4.29 bug:** merging several alerts into a *new* case without a case template fails (`local variable 'case_template_title_prefix' referenced before assignment`) and leaves the alerts marked *Merged* with no case. Merge **one** alert into a new case first, then the rest into that **existing** case (filter *Status: Merged* and the day).
2. Classification **Intrusion-Attempts: Login attempts**; the asset's compromise status; severity (Medium for a failed, contained attempt; High if anything succeeded).
3. A closing note: summary, question and answer with the evidence, timeline, metrics, verdict, side findings.
4. Status **True positive without impact** (or *with impact*), then **Close case**.

## Measured on 2026-12-10 (scenario 1)

| Metric | Value |
|---|---|
| Time to detect (first Wazuh alert at level 10+) | about 2 s (network sensor: MISP match and Suricata signature) |
| Time to detect from the host's own logs (5763) | about 6 s |
| Time to respond (enrichment comment to approved block) | 3 min 13 s |
| Phase gap (attack end to replay, a RAM constraint of the lab) | about 19 min |
| Time to close (first IRIS alert to closed case) | about 65 min, of which about 40 min went to an unrelated alert storm; about 25 min for the incident itself |

## Why it's built this way

- **Two independent detection layers.** The network sensor flagged the scan first (helped by the MISP indicator), and the host's own logs flagged it a few seconds later. Either one alone would have caught it.
- **"No success" is confirmed from the host, not only from the SIEM.** `wtmp` and the socket list come from the endpoint itself; if logging had been tampered with, they would disagree with Wazuh.
- **One question per attacker, one case per incident.** 33 alerts became one approval and one case.
- **The block is short and approved.** A wrong block heals itself in 10 minutes; the analyst's note says why it was applied.

## Lessons from the test run

- **Check every clock before timing anything.** Kali's first time sync took 4 min 20 s after boot, and its clock was 2.5 s off before it: more than the detection time being measured. The attack script refuses to run until `NTPSynchronized=yes`.
- **Expect a second incident in the queue.** While this case was open, a rootcheck false-positive storm on soc-tools put about 340 "kernel rootkit" alerts into IRIS and 337 runs into Shuffle. Pausing Shuffle's runner, fixing the source and purging only the noise kept the real case intact ([m7-scenarios.md](../docs/m7-scenarios.md#the-alert-storm-during-scenario-1)).
