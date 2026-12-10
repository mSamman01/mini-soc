# Milestone 7: End-to-end scenarios

_Status: in progress. Step 0 (detection gaps) done on 2026-12-10, 00:00–00:44 UTC; scenario 1 done on 2026-12-10, 14:04–15:52 UTC. Every step is an entry in [status.md](status.md) (7.0–7.13) and every lab change a row in [changelog.md](changelog.md)._

**Goal:** five attack scenarios, each taken through the whole pipeline (detect → enrich → case → investigate → respond → close), each with a playbook and measured times.

**How each scenario runs (RAM):** the laptop can't run all five VMs at once, so every scenario has two phases. Phase 1, attack and detection, live: Wazuh-SOC, aegis-victim and Kali, with soc-tools off; time-to-detect is measured here. Phase 2, Kali off and soc-tools on: `minisoc-replay.py` sends the stored alerts to IRIS and Shuffle, then enrichment, the approved response, the Velociraptor investigation and closure. The gap between the phases is reported separately.

| # | Scenario | Status |
|---|---|---|
| 0 | Close the detection gaps found in milestone 6 | **Done** (below) |
| 1 | SSH brute force from Kali | **Done** 2026-12-10 ([below](#scenario-1-ssh-brute-force-from-kali)) |
| 2 | Port scan and service discovery | Next |
| 3 | EICAR test file downloaded on aegis-victim | |
| 4 | Connection to a lab IP that MISP lists as malicious | |
| 5 | Persistence on aegis-victim (cron job) | |

## Step 0: closing the detection gaps

**Why:** the milestone 6 investigation found two privileged accounts on aegis-victim that Wazuh had seen being created, but the pipeline never raised them. Only alerts of level 10 and up become IRIS alerts, and account creation was level 8, deletion level 3. A new file in `/etc/sudoers.d` or an `authorized_keys` file raised no alert at all. Scenario 5 (persistence) would have slipped through, so the gaps were fixed before any scenario.

**What Wazuh's own rules did, tested with `wazuh-logtest` before any change** ([test lines](../wazuh/manager/tests/accounts-logtest.txt)):

| Change on the victim | Default rule | Level |
|---|---|---|
| `useradd` of a login account (UID 1000+) | 5902 | 8 |
| `userdel` | 5903 | 3 |
| `usermod -aG sudo` | **none: invisible** (a third gap, found by the test) | – |
| `gpasswd -a <user> sudo` | 2961 | 5 |
| `gpasswd -a <user>` to any other group | 2960 | 2 (below the alert threshold: nothing stored) |

**What was built:**

| Part | Where | Details |
|---|---|---|
| Rules 100300–100303, account changes | Wazuh-SOC | [minisoc_persistence_rules.xml](../wazuh/manager/rules/minisoc_persistence_rules.xml). Login account created (10, T1136.001), account deleted (10, T1531), account added to `sudo`, `admin`, `wheel`, `docker` or `lxd` with `usermod` or `gpasswd` (12, T1098). System accounts (UID below 1000) and ordinary groups stay at Wazuh's levels |
| Rules 100310–100313, persistence locations | Wazuh-SOC | Same file. File integrity events for sudoers (12, T1548.003), `authorized_keys` (12, T1098.004), cron (10, T1053.003) and systemd units (10, T1543.002) |
| Real-time file monitoring | aegis-victim's agent | [ossec.conf excerpt](../lab-vms/aegis-victim/ossec.conf-syscheck-persistence.excerpt.txt): `/etc/sudoers`, `/etc/sudoers.d`, `/etc/crontab`, `/etc/cron.d`, `/var/spool/cron/crontabs`, `/etc/systemd/system`, and `authorized_keys` under `/root/.ssh` and `/home`. Changes are recorded with a diff (`report_changes`), except for systemd units |
| Regression test | Wazuh-SOC | 9 log lines and the expected `wazuh-logtest` result, compared with `diff` ([tests](../wazuh/manager/tests/README.md)). Run before every restart of the manager after a rule change |
| Live test | aegis-victim | [test-persistence-detections.sh](../lab-vms/aegis-victim/test-persistence-detections.sh): makes each change once (test account `mst-test` with no password, comment-only sudoers and cron files, a unit file that is never enabled, a key line that isn't a key) and undoes everything on exit |

**Live result (second run, 2026-12-10 00:31:51–00:33:28 UTC): 14 of 14 changes alerted**, each 0–2 s after the change on the victim; the IRIS alert checked (#48) was created 2 s after its event.

| Change | Alert | Level |
|---|---|---|
| Account `mst-test` created | 100300 | 10 |
| `usermod -aG sudo` | 100302 | 12 |
| `gpasswd -a mst-test lxd` | 100303 | 12 |
| `authorized_keys` added, removed | 100311 ×2 | 12 |
| File in `/etc/sudoers.d` added, removed | 100310 ×2 | 12 |
| File in `/etc/cron.d` and a user crontab, each added and removed | 100312 ×4 | 10 |
| Unit file in `/etc/systemd/system` added, removed | 100313 ×2 | 10 |
| Account deleted | 100301 | 10 |

**The mistake the live test caught.** The first live run raised 13 of 14: `gpasswd -a mst-test lxd` raised nothing. The `gpasswd` rule had been built on top of Wazuh's rule 2961, which only matches the group `sudo`, and the logtest line used `sudo`, so the test passed. For any other group Wazuh stops at rule 2960 (level 2), and the custom rule was never even tried. The fix makes rule 100303 a child of both 2960 and 2961: Wazuh tries a matched rule's children in order and keeps the first match, so for `sudo` 2961 always wins first. The real `lxd` line is now line 9 of the regression test. **Lesson: test every value a rule is meant to catch, not just the one the parent rule already covers.**

**Checked before closing anything:** IRIS had 29 new alerts, not the 27 expected. A search of the Wazuh archive explained the 2 extra ones: `crontab` saves a crontab by writing a temporary file (`tmp.XXXXXX`) in the spool folder and renaming it, and the real-time monitor caught that short-lived file in the second run (not in the first: it's a race). All 29 were closed in one batch as *Legitimate* (detection test).

![IRIS: the test alerts closed in one batch update](screenshots/m7-0-1-iris-test-alerts-closed.png)

**Left as is, on purpose:**
- The crontab temporary-file alerts: they come from the same real edit and add at most 2 alerts per change.
- The laptop (agent 001) stays outside the IRIS scope. Its Sysmon rules raise 40–130 alerts of level 10+ a day, and on 2026-12-09 Sysmon **dropped registry events** from a full driver queue (rule 61643), a visibility gap. Both go into the laptop Sysmon tuning item.

## Scenario 1: SSH brute force from Kali

**Run:** 2026-12-10, phase 1 14:04–14:22 UTC, phase 2 14:30–15:52 UTC. **Case:** IRIS #3, closed 15:42 UTC as *True positive without impact*. **Playbook:** [ssh-brute-force.md](../playbooks/ssh-brute-force.md). **Attack files:** [scenarios/1-ssh-bruteforce](../scenarios/1-ssh-bruteforce/README.md).

**The attack:** Hydra on Kali (192.168.56.40) tried 6 usernames (`root admin ubuntu test oracle labadmin`) with 8 common passwords against SSH on aegis-victim: 48 guesses in 37.5 s, none valid. A **failed** brute force was chosen on purpose (the shorter option); "did the attacker get in, and what did they do?" belongs to scenario 5. The script sends nothing until four guards pass: it runs on Kali, Kali's clock is synced, Kali's NAT link is down, and 192.168.56.30 answers ARP with the victim's MAC address.

**The clock guard mattered.** Kali's first time sync came 4 min 20 s after boot (the notes said about 2 minutes), and before it Kali's clock was 2.5 s off, more than the detection time being measured. The first run of the script stopped at the guard; the second ran after the sync.

### Detection (phase 1, soc-tools off)

157 Wazuh alerts mentioned 192.168.56.40, all on aegis-victim; **33 at level 10 or more** (25 × 100200, 3 × 100202, 3 × 5551, 1 × 5712, 1 × 5763), the alerts that become IRIS alerts and Shuffle runs.

| Time (UTC) | After the start | Event |
|---|---|---|
| 14:16:59.376 | −0.03 s | The script's guard ping, seen by Suricata (`GPL ICMP PING *NIX`) |
| 14:16:59.404 | 0 | Hydra starts (Kali's clock) |
| 14:16:59.785 | +0.4 s | Suricata: `ET SCAN Potential SSH Scan` |
| **14:17:01** | **≈ 2 s** | **First Wazuh alerts at level 10+**: Suricata records and signatures from a MISP-listed IP (100200, 100202) |
| 14:17:05 | +6 s | 5763: brute force against real accounts (`root`, `labadmin`), from the victim's own logs |
| 14:17:07 | +8 s | 5551: PAM, multiple failed logins |
| 14:17:09 | +10 s | 5712: brute force against non-existent users |
| 14:17:36.9 | +37.5 s | Hydra ends, 0 valid passwords |

The two clocks agree: Kali sent the guard ping 28 ms before its own start timestamp, and Suricata on the victim stamped it at that moment. Alert times are stored to the second, so time-to-detect is "about 2 s". The same number of level-10+ alerts (33) showed in the Wazuh dashboard with `agent.name:aegis-victim and (data.srcip:"192.168.56.40" or data.src_ip:"192.168.56.40") and rule.level >= 10`.

![Wazuh: the 33 alerts of level 10+ from Kali during the brute force](screenshots/m7-1-1-wazuh-bruteforce-alerts.png)

### Response, investigation and closure (phase 2, Kali off, soc-tools on)

- **Replay:** `minisoc-replay.py` (dry run, then `--send --max 40`, 20 s apart) sent the 33 stored alerts to IRIS and Shuffle, 14:36:5x–14:47 UTC, 33 of 33 without errors. One later alert was left out on purpose: Suricata's flow summary of the guard ping (14:22:04, written when the flow timed out), a duplicate of IRIS alert #50.
- **Enrichment** (14:36:58, IRIS alert #50): *HIGH*, "the Wazuh rule matched a MISP indicator; live check: no answer" (MISP stays off for RAM; Wazuh's daily copy of MISP's indicators did the matching). Lab IPs go to MISP only, so nothing was sent to VirusTotal or AbuseIPDB.
- **Containment:** one approval for the whole burst: Discord's *APPROVAL NEEDED* message (no link in it, by design) at 14:37 UTC, **Continue at 14:40:11 UTC** with the note "S1: SSH brute force from .40 (48 failed guesses, MISP match), block 10 min". Wazuh rule 651 (blocked) at 14:40:13 and 652 (lifted) at 14:50:12, 600 s later.
- **Investigation:** Velociraptor collection `F.DCDC404RE1SIS` (15:15:12 UTC) on the victim, without logging in: `Linux.Sys.LastUserLogin` (31 logins in `wtmp`: `labadmin` × 27 and `svc_backup` × 4, **all from 192.168.56.1**; the last, 14:10:10, was the analyst's own sensor check) and `Linux.Network.NetstatEnriched` (6 sockets, none to or from .40). Together with Wazuh (no 5715 or 40112 for .40), three independent sources say the attack failed.
- **Case #3:** the 33 alerts merged into one case (IOC 192.168.56.40, asset aegis-victim *not compromised*), classification *Intrusion-Attempts: Login attempts*, severity Medium, a closing note with the question, evidence, timeline and metrics; closed 15:42 UTC as *True positive without impact*. Two stray milestone 5 test alerts (#8, #9, 2026-12-07) were closed as *Legitimate* first.

![IRIS alert #50: Shuffle's enrichment and the approved containment](screenshots/m7-1-2-iris-enrichment-and-containment.png)

![Velociraptor: every login on the victim, grouped by source](screenshots/m7-1-3-velociraptor-logins-by-source.png)

![IRIS case #3, closed](screenshots/m7-1-4-iris-case3-closed.png)

![Discord: the approval request (14:37 UTC) and the response after Continue (14:40 UTC)](screenshots/m7-1-6-discord-approval-and-response.png)

### Metrics

| Metric | Value |
|---|---|
| Time to detect, network sensor | about 2 s |
| Time to detect, host logs (5763) | about 6 s |
| Phase gap (attack end to replay) | about 19 min (lab RAM constraint) |
| Time to respond (enrichment comment to approved block) | 3 min 13 s |
| Approval request in Discord to decision | about 3 min (14:37 to 14:40:11) |
| Time to close (first IRIS alert 14:36:58 to case closed 15:42) | about 65 min, of which about 40 min went to the alert storm below |
| Alerts → approvals → cases | 33 → 1 → 1 |

### The alert storm during scenario 1

At 14:41 and 14:50 UTC, while the replay ran, IRIS filled up with **"Possible kernel level rootkit"** alerts (Wazuh rule 521, level 11) from **soc-tools**: 338 by 14:53.

- **What they were:** 336 said *"Anomaly detected in file '/var/lib/docker/rootfs/overlayfs/<id>/…'. Hidden from stats, but showing up on readdir"*, all inside the root filesystems of **two containers** (202 and 134 alerts), Python/Alpine images, i.e. Shuffle app containers. The other 2 were *"Process … hidden from /proc"* (14:30:22 at boot, 14:43:36 during the replay).
- **Root cause:** rootcheck runs a full scan at every agent start, so at every boot of soc-tools. Phase 2 boots soc-tools and immediately makes Shuffle start and remove dozens of short-lived containers. The scan listed a container's directory, the container was removed, the files could no longer be opened, and each one was reported as hidden. A known false-positive pattern; the "hidden process" alerts are the same race for processes.
- **Blast radius:** rule 521 is level 11 on a lab agent, so every alert went to **IRIS (338) and Shuffle (337)**. With Shuffle's runner limited to 2 runs at a time, soc-tools hit a **load average of 22.8 on 2 vCPUs** with 312 MB of memory left, and the backlog would have run for more than an hour, posting an IRIS comment and a Discord message per run.
- **Handled like an incident:**
  1. *Contain:* stopped only `shuffle-orborus` (the runner), 14:57 UTC; the backend kept accepting webhooks and the queue stayed intact. Load fell to 8.5 within a minute.
  2. *Fix at the source:* soc-tools' agent got `<ignore type="sregex">^/var/lib/docker/rootfs/</ignore>` ([excerpt](../lab-vms/soc-tools/ossec.conf-rootcheck-docker.excerpt.txt)), 14:59 UTC. The next scan took **50 s instead of about 23 min** and reported **0** container-filesystem anomalies. Trade-off: the hidden-file check no longer looks inside running containers' filesystems; the host's own directories and the hidden-process, port and interface checks are unchanged.
  3. *Clean up precisely:* [minisoc-queue-report.sh](../tools-vm/shuffle/minisoc-queue-report.sh) and [minisoc-queue-purge.py](../tools-vm/shuffle/minisoc-queue-purge.py) (dry run first) deleted **274 queued rule-521 runs and their 268 EXECUTING records**, and **kept 14 queued brute-force runs** (13 × 100200, 1 × 5551) that had been stuck behind the storm; orborus then finished those. The rule-521 alerts in IRIS were closed as *False Positive*.
- **Design gap found:** the Wazuh → IRIS and Wazuh → Shuffle integrations have no storm protection, so one noisy rule floods the case queue and the automation. Backlog: a per-rule rate limit or aggregation in `custom-iris.py` and `custom-shuffle.py`.

![Discord during the storm: rootkit false positives, with one real brute-force alert buried among them](screenshots/m7-1-7-discord-rootkit-storm.png)

![Discord after the purge: the kept brute-force runs finishing (15:09 UTC)](screenshots/m7-1-8-discord-kept-runs-after-purge.png)

### Other findings

- **IRIS 2.4.29: "merge several alerts into a new case" without a case template fails** with `local variable 'case_template_title_prefix' referenced before assignment`, and it is not atomic: the 33 alerts were left marked *Merged* with no case. Workaround (in the playbook): merge one alert into a new case, then the rest into that existing case.
- **A late flow record can re-trigger a block offer.** Suricata writes a flow summary when the flow times out (here 5 minutes after the ping), and Shuffle's de-duplication keys on the IP plus the 10-minute slice of the *alert's* time, so a late record falls into a new slice. It wasn't replayed here; options: key on a longer window, or never offer a block for `event_type: flow`.
- **The Velociraptor client on the victim used about 1,950 s of CPU in its first 66 minutes** (mostly system time), likely a tight reconnect loop while the server was off in phase 1. To measure in scenario 2.
- **Shuffle's queue in 2.3.0 only points at runs:** the queue documents' `execution_argument` is empty; the alert is in the run record.
- **The November logins from 192.168.56.108** left no record in the victim's `wtmp` (only .1 appears), so they weren't interactive sessions.

### Session end

Shuffle's session-end routine: 0 waiting runs; **101 of 152 run records still held the responder password** (finished `minisoc-enrich` runs) and were deleted, with the orphaned run `f363b81d…` of 2026-12-03; indices merged; all six secrets found in **0 places**; Shuffle stopped. Shutdown 15:51–15:52 UTC with snapshots `m7-s1-done-2026-12-10` on aegis-victim and soc-tools (Wazuh-SOC unchanged, no snapshot).

Scenario 1 touches the security operations and incident response material in CompTIA CySA+ CS0-004: brute-force indicators, SIEM scoping, threat-intel matching, approval-gated containment, corroborating evidence from the endpoint, false-positive analysis and tuning, and case documentation.
