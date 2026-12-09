# Milestone 6: Investigation (Velociraptor)

_Status: done on 2026-12-09 (UTC). Session A, install: 2026-12-08 14:30–16:05 UTC. Session B, the investigation of IRIS case #2: part 1 on 2026-12-08 23:38 → 12-09 00:45 UTC, part 2 on 2026-12-09 14:10–15:30 UTC. Every step is an entry in [status.md](status.md) (6.0–6.48) and every lab change a row in the [changelog](changelog.md)._

**Goal:** from inside a case, collect evidence from the endpoint (processes, network connections, persistence, recent files) and answer the case's question with evidence, not with a story.

**The case:** IRIS case #2, opened on 2026-11-30 from alert #2. Wazuh rule 100202 (level 12) saw aegis-victim (192.168.56.30) connect to 192.168.56.40:8080, a MISP indicator, on 2026-11-28 at 00:17:42 UTC. Open task: *find the process on aegis-victim that made the request*.

## What was built

| Part | Where | Details |
|---|---|---|
| Velociraptor 0.77.4 server | soc-tools | Native package, service `velociraptor_server` as user `velociraptor`; clients connect to `192.168.56.20:8000`, the GUI on `:8889` answers only the laptop. Install, checks and findings: [tools-vm/velociraptor](../tools-vm/velociraptor/README.md) |
| Velociraptor client | aegis-victim | Service `velociraptor_client` (root), client ID `C.e750dce14db00dc4`; the running binary has the SHA-256 of the signed release |
| Custom artifact `Custom.MiniSOC.AccountAudit` | Velociraptor | [YAML](../tools-vm/velociraptor/artifacts/Custom.MiniSOC.AccountAudit.yaml). Password state of every account read from `/etc/shadow` **without returning the hashes** (locked, password set, empty, last change, expiry), the sudoers files and their active rules, and `/etc/ld.so.preload` |
| `alert-archive-grep.py` | Wazuh-SOC (copied to `/tmp`, run, removed) | [Script](../wazuh/manager/scripts/alert-archive-grep.py). Read-only search of Wazuh's daily alert files in real date order, with totals by rule, agent and day. The SIEM's record, kept off the endpoint |
| `remove-aegis-leftovers.sh` | aegis-victim (run once) | [Script](../lab-vms/aegis-victim/remove-aegis-leftovers.sh). The eradication step: refuses any other host, shows the state before, archives what it removes, removes the sudo rule first and checks sudo's configuration, deletes the accounts, shows the state after |
| Playbook | Repo | [playbooks/investigate-endpoint-velociraptor.md](../playbooks/investigate-endpoint-velociraptor.md) |

## How the investigation ran

**Evidence rule:** no login on the victim until its shell history and logs were collected. A login appends to `.bash_history`, adds lines to `auth.log` and `wtmp` and changes file times in the home folder, the very things being collected. The victim was checked from outside instead: the Velociraptor client's connection on soc-tools, the Wazuh agent's keep-alive on the manager, and its console screen through VirtualBox.

| Step | Source | Result |
|---|---|---|
| 1. Volatile state first | `Linux.Sys.Pslist` + `Linux.Network.NetstatEnriched` (`F.DCC9JDVP7PHIA`, 117 rows) | 23 user-space processes, all boot-time services, none from `/tmp`, `/var/tmp` or `/dev/shm`, none deleted. 6 sockets, the only outbound ones to the lab's own Wazuh and Velociraptor servers. No connection to .40. The victim had rebooted since 11-28, so this shows the current state only |
| 2. Shell history | `Linux.Sys.BashHistory` (`F.DCC9SBVAC1UCA`, 226 lines) | **Answer: `curl -s -m 5 http://192.168.56.40:8080/`, typed by `labadmin` inside the hostname guard of milestone 2 test 5f** (row 188). A second run (row 204, 00:59:20 UTC) was undocumented; [m2-threat-intel.md](m2-threat-intel.md) was corrected. An unknown account, `svc_backup`, had its own history: `sudo cat /etc/shadow` |
| 3. The SIEM's record | Wazuh alert archive, 31 daily files | `svc_backup` and a second account, `aegis-exec`, were created on 2026-11-17 at 17:48:27, during the user's earlier **Aegis** project. `svc_backup` was brute-forced and logged in to on 11-17 and 11-19 (staged tests). Nothing since |
| 4. Accounts and persistence | One collection, 8 artifacts (`F.DCCMC23GKU2HO`, 259 rows) | `svc_backup`: password, not locked, never expires, member of `sudo`. `aegis-exec`: key-only, plus **`/etc/sudoers.d/aegis-gate`: `aegis-exec ALL=(root) NOPASSWD: /usr/local/sbin/aegis-gate`**. No `ld.so.preload`, no user crontabs, stock cron and sudoers files otherwise |
| 5. File sweep | `Linux.Search.FileFinder` over `/etc /home /root /tmp /var/tmp /dev/shm /var/spool/cron /usr/local /opt`, SHA-256, no upload (`F.DCCMLQPN03BCG`, 1,814 rows); filtered by date in the notebook | The Aegis files in time order (below). They also filled a gap in Wazuh's record: `svc_backup`'s first successful login on 11-17 at 18:03:15 had no "accepted" alert, but its `motd.legal-displayed` file was created at that second |
| 6. Collect before removing | `FileFinder` with upload (`F.DCCMSQTLSG9IK` and the gate-log collection) | Both versions of the gate script, the public key and the gate's log, each SHA-256 identical to step 5 |
| 7. Two sources for its use | The gate's own log on the victim, and the Wazuh archive off it | 20 logins as `aegis-exec`, **all with the same key from the laptop (192.168.56.1)**, only on 11-17 and 11-19; last at 11-19 16:14:23. The last lab reset left `svc_backup` unlocked |
| 8. Decide, remove, verify | `remove-aegis-leftovers.sh`; Wazuh | Both accounts, the sudo rule, the gate and the setup files removed on 12-09 at 15:19 UTC. The "before" hashes matched the collected ones. Wazuh recorded the run (rule 5402) and both deletions (rule 5903) |
| 9. Close the case | DFIR-IRIS | Note with the evidence table, tasks Done / Done / Canceled, asset *not compromised*, status **Legitimate**, closed 2026-12-09 |

![Sudoers rules found by the custom artifact](screenshots/m6-14-notebook-sudoers-aegis-gate.png)

## What the Aegis leftovers were

The Aegis project (an AI SOC investigator built before Mini SOC) needed to act on the victim. One setup run, `sudo bash setup-lab.sh "$(cat aegis_lab.pub)"` (history row 26), built a response channel and a target:

- **`aegis-exec`**, key-only. Its single SSH key (comment `aegis@laptop`) carried `restrict`, `from=192.168.56.1` and the forced command `sudo -n /usr/local/sbin/aegis-gate`, and sudo allowed exactly that command as root without a password.
- **`aegis-gate`**, an allow-list, not a shell: `status|lock|unlock <user>` (non-protected accounts with UID ≥ 1000) and, from 11-19, `block-status|block|unblock <ip>` (lab addresses only, never the laptop, Wazuh or the host itself, in an nftables table of its own). It checked every request again on the target and logged each one.
- **`svc_backup`**, the deliberately weak target: password, `sudo` membership. Aegis locked it, blocked the attacker (.108), then unlocked it to reset the lab.

A good design for its purpose (defence in depth: source address, forced command, a single sudo rule, an allow-list), but still a live path to root-run actions and a sudo account with a known test password, undocumented in Mini SOC. It could have unlocked `svc_backup` again after a lock, it could block soc-tools, and it would have collided with milestone 5's own response and milestone 7's brute-force scenario.

![Key, password state and the Aegis file timeline](screenshots/m6-15-notebook-key-and-password-state.png)

### Timeline (UTC)

| Time | Event | Source |
|---|---|---|
| 2026-11-17 17:47:43 | `setup-lab.sh`, `aegis-gate` (2,401 B) and `aegis_lab.pub` copied to `labadmin`'s home | File times |
| 17:48:27 | `sudo bash setup-lab.sh '<public key>'`: both accounts, the key and the sudo rule in the same second | Wazuh 5402, 5902; file times |
| 17:49:20–17:49:24 | First gate tests: `lock root` and `whoami` refused | Gate log; Wazuh 5715, 5402 |
| 18:03:15 | First successful `svc_backup` login (missing from Wazuh) | `motd.legal-displayed` |
| 18:50:13–18:50:29 | `svc_backup` logs in from the laptop and runs `sudo cat /etc/shadow` | Wazuh 5715, 5403; `.sudo_as_admin_successful` |
| 18:59:50 | Aegis locks `svc_backup`; its session ends the same second | Gate log; Wazuh 5502 |
| 2026-11-19 15:43:21 | New gate version installed (`sudo install … /usr/local/sbin/aegis-gate`; not in the saved history) | Wazuh 5402; file times |
| 15:59–16:04 | Scripted brute force and logins as `svc_backup` from 192.168.56.108, `sudo cat /etc/shadow` | Wazuh 5551, 5763, 40112 |
| 16:08:18–16:08:22 | Aegis blocks .108 and locks `svc_backup` | Gate log |
| 16:14:09–16:14:23 | Lab reset: `svc_backup` unlocked, .108 unblocked; last use | Gate log; Wazuh |
| 2026-11-28 00:17:42 and 00:59:20 | The two 5f `curl` runs to .40:8080 (the case's alert) | History rows 188 and 204; Suricata flows |
| 2026-12-09 15:19:03–15:19:06 | Leftovers removed | Cleanup output; Wazuh 5402, 5903 |

![Cleanup on the victim](screenshots/m6-18-cleanup-aegis-leftovers.png)

## Results

| Measure | Value |
|---|---|
| Case question answered | 39 minutes after session B started (boot, triage, two collections, history filter) |
| Case #2 open → closed | 2026-11-30 → 2026-12-09 (it waited for the endpoint tool) |
| Collections on the victim | 7 (one wasted by a wrong parameter, one returned nothing for a reason found below) |
| Verdict | **Not compromised.** The alert was an authorised test (benign true positive, closed as *Legitimate*). The Aegis leftovers were authorised but stale privileged access, now removed |

![IRIS case #2 closed](screenshots/m6-20-iris-case2-closed.png)

## Findings

1. **"Zero results" is only evidence if the search actually ran.** `Linux.Search.FileFinder` returned 0 rows in 37 ms. With `LocalFilesystemOnly=Y` (the default) it only descends into block devices whose major number is in its built-in list, and the victim's LVM root apparently isn't. With `LocalFilesystemOnly=N` and a bounded glob it returned 1,814 rows. Check `RowsScanned` and the duration before trusting an empty result.
2. **Review the request before launching.** One rerun went out with the literal text `{a,b,…}` as its glob, copied from an explanation. The *Review* page shows the request's parameters as JSON; reading it costs seconds, a wasted collection costs a run on the evidence machine.
3. **Collections waited 5–6 minutes when the laptop was short of RAM.** The victim's console showed `watchdog: BUG: soft lockup - CPU#0 stuck for 84s! [swapper/0:0]`: the host didn't schedule the VM for 84 s (laptop at 0.49 GB free). The client then reconnected on a new port and ran the queued collection. Keep at least about 0.6 GB free with three VMs running.
4. **`Linux.Sys.Crontab` uploads the cron files by default** (15 files here). Harmless for cron, but know which artifacts upload before collecting on a machine with secrets.
5. **History isn't a complete record.** The 11-19 gate install and the scripted logins left no history line; non-interactive SSH commands, sessions ended by a power-off and commands starting with a space aren't saved. Wazuh had them.
6. **File times filled a gap in the SIEM.** A home folder's `.cache/motd.legal-displayed` is created at an account's first interactive login, and `.sudo_as_admin_successful` at its first `sudo`.
7. **Read the raw event before writing the closing note.** IRIS alert #19 (rule 40101, level 12) was first attributed to `sudo -u velociraptor`; the raw log showed `sudo -u nobody`, from a permission test.

## Detection gaps (backlog)

- **Account creation** (Wazuh 5902) is level 8 and **account deletion** (5903) level 3, both below the IRIS threshold of 10. A new local account on the victim never reaches a case (ATT&CK T1136.001). Planned: a local rule that raises them for lab agents.
- **A new file in `/etc/sudoers.d`** raised no alert: the archive search for `aegis-gate` found no file-integrity alert, only the sudo and login events (probably because the agent's first integrity scan, which only builds the baseline, hadn't finished that day). Planned: file integrity monitoring of `/etc/sudoers.d` and `authorized_keys` files with a high level (T1548.003, T1098.004).
- Wazuh missed one successful login on 11-17, probably while the victim's syslog format was being changed that evening.

## CySA+ CS0-004

- Incident response: evidence acquisition, order of volatility, chain of custody (collection IDs and SHA-256 for every file), eradication and recovery, post-incident documentation.
- Threat hunting and indicators of compromise: persistence through accounts, SSH keys, sudo rules, cron and services; ATT&CK T1136.001, T1098.004, T1548.003, T1003.008.
- Identity and access management: privileged-access review of every account that can log in or become root.

## Screenshots

`m6-1` … `m6-13`: the install (session A). `m6-14` sudoers rules, `m6-15` the key and password state, `m6-16` the Aegis file timeline, `m6-17` the setup command in the history, `m6-18` the cleanup, `m6-19` Wazuh confirming it, `m6-20` and `m6-21` the closed case and its note. Session B part 1's raw screenshots stay out of the repo.
