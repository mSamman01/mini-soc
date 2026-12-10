# Milestone 7: End-to-end scenarios

_Status: in progress. Step 0 (detection gaps) done on 2026-12-10, 00:00–00:44 UTC. Every step is an entry in [status.md](status.md) (7.0–7.9) and every lab change a row in [changelog.md](changelog.md)._

**Goal:** five attack scenarios, each taken through the whole pipeline (detect → enrich → case → investigate → respond → close), each with a playbook and measured times.

**How each scenario runs (RAM):** the laptop can't run all five VMs at once, so every scenario has two phases. Phase 1, attack and detection, live: Wazuh-SOC, aegis-victim and Kali, with soc-tools off; time-to-detect is measured here. Phase 2, Kali off and soc-tools on: `minisoc-replay.py` sends the stored alerts to IRIS and Shuffle, then enrichment, the approved response, the Velociraptor investigation and closure. The gap between the phases is reported separately.

| # | Scenario | Status |
|---|---|---|
| 0 | Close the detection gaps found in milestone 6 | **Done** (below) |
| 1 | SSH brute force from Kali | Next |
| 2 | Port scan and service discovery | |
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
