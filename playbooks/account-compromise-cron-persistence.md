# Playbook: account compromised by password guessing, with cron persistence

_Mini SOC, milestone 7 scenario 5. Tools: Wazuh (auth logs, real-time file monitoring, Suricata, the MISP indicator list), Shuffle (`minisoc-enrich`, approved block), DFIR-IRIS, Velociraptor. Tested 2026-12-11/12: [docs/m7-scenarios.md](../docs/m7-scenarios.md#scenario-5-password-guessing-that-succeeds-then-cron-persistence-with-a-beacon). For a brute force that did **not** succeed, use [ssh-brute-force.md](ssh-brute-force.md)._

## When this playbook starts

| Rule | Level | What it means |
|---|---|---|
| **40112** | 12 | **Several failed logins, then a successful one, from the same address.** The guessing worked |
| **100209** | 12 | **A successful SSH login from a MISP-listed IP**, even without failures first (a stolen password or key) |
| **100312** | 10 | **A cron file was added or changed** (`/etc/crontab`, `/etc/cron.d/`, `/var/spool/cron/`), real-time. The alert names the file but carries **no diff for a new file** |
| 5763 / 2502 / 100200 | 10 | The guessing itself: sshd brute force, PAM "more authentication failures", SSH traffic from a MISP-listed IP |
| 100202 + 100201 | 12 / 10 | The host connecting **to** a MISP-listed IP, for example `ET HUNTING curl User-Agent to Dotted Quad`: a script checking in |

**The question changes the moment 40112 or 100209 appears:** not "did they get in?" but "what did they do while they were in?".

## 1. Triage (IRIS, about 3 minutes)

1. **Alerts → Status: New.** Group by host and source IP: the guessing, the success, then anything on that host in the following minutes.
2. Read the **40112 / 100209** alert's raw log: the account, the source IP and port, the exact second (`Accepted password for <user> from <ip> port <port>`).
3. Look for what came **right after** the login on the same host, seconds apart: **100312** (cron), 100310 (sudoers), 100311 (`authorized_keys`), 100313 (systemd unit), 100300/100302 (new account, privileged group), then outgoing connections (100201/100202).
4. Severity **High**: this is a compromise, not an attempt.

## 2. Contain (Shuffle, about 1 minute)

Approve the block of the source IP with a note (account, time of the login, what was planted), following [contain-attacking-ip.md](contain-attacking-ip.md). Know what it does and doesn't do:

- `firewall-drop` drops traffic **from** the IP (INPUT and FORWARD). A beacon from the host still **leaves**; only the replies are cut. The C2 channel ends when the persistence is removed (step 5).
- **Expect a second offer** from late flow records in the next 10-minute slice: answer **Stop** ("duplicate").
- Check rule 651 now and **652 about 600 s later**. If 652 is late, see "Lessons" below before suspecting Wazuh.

## 3. Scope (Wazuh, about 3 minutes)

Wait about 5 minutes for flow records, then hunt with the read-only script (routine in `docs/status.md`), matching both the IP and the account, because the host-side alerts (cron, accounts) carry no IP:

```bash
sudo /var/ossec/framework/python/bin/python3 alert-archive-grep.py '^\{"timestamp":"<day>T(<hour>:<minutes>):.*(<source IP, dots escaped>|<account>)' --since <day>
```

Count the beacons (100202/100201 per check-in). **After midnight UTC, the previous day's alert file is `.json.gz`**: the script reads both; a home-made query must too.

## 4. Investigate the host (Velociraptor, about 10 minutes)

**Questions:** *how did they get in, what exactly did they plant, did it run, is anything still running, and can they come back?* Follow [investigate-endpoint-velociraptor.md](investigate-endpoint-velociraptor.md). **No login on the host before the collection.** One collection:

| Artifact | Settings | Answers |
|---|---|---|
| `Linux.Sys.Pslist`, `Linux.Network.NetstatEnriched` | `ConnectionStatusRegex` = `.` | Is a process of the account or a connection to the source still there? |
| `Linux.Sys.Crontab` | defaults (uploads the cron files) | The planted command. **Its parser reads a user crontab as a system crontab**: it shows the first word of the command as *User* (here `curl`) and lists the file twice. Read the uploaded file |
| `Linux.Sys.Users`, `Custom.MiniSOC.AccountAudit` | | Can the account still log in (password, key)? Can it become root? |
| `Linux.Sys.LastUserLogin`, `Linux.Sys.BashHistory` | | Usually **empty for this attack**: a login that runs one command has no terminal, so no `wtmp` entry and no history |
| `Linux.Search.FileFinder` | glob `/{var/log/auth.log,var/log/auth.log.1,var/log/syslog,var/log/syslog.1,var/ossec/logs/active-responses.log,var/ossec/logs/ossec.log}`, **`LocalFilesystemOnly` = N**, `Upload_File` = Y, `Calculate_Hash` = Y | The raw record: `auth.log` (failures, `Accepted …`, session length), `syslog` (one `CRON[…]: (<user>) CMD (…)` line per run), the Wazuh agent's view of the block |

`Linux.Syslog.SSHLogin` returned nothing on Ubuntu 24.04 (RFC 3339 timestamps), hence the raw `auth.log`. Export the collection (*Prepare Download*) when the logs need reading offline; it holds no sample, only logs and tables.

If the collection stays *Scheduled* while the client shows "N seconds ago" instead of *Connected*, it isn't lost: it runs when the client reconnects (see "Lessons").

## 5. Remove and verify (about 2 minutes)

Get the owner's decision first (lock and expire, or delete with an archive). Then a reviewed, guarded script, never typed commands ([example](../scenarios/5-cron-persistence/remove-cron-persistence.sh)):

1. Guards: host, root, the account's UID, and **the crontab's SHA-256 equal to the collected copy** (if it changed, collect again).
2. State before (account, `passwd -S`, crontab, processes, sessions, cron-run count, firewall rules).
3. Archive the crontab and the home folder to `/root` (mode 600).
4. **Lock and expire the account first** (no new login), then `crontab -r` (no new runs), end the account's processes (a beacon may be running at that very second), then `userdel -r`.
5. State after, then confirm in Wazuh: **100312 `deleted`**, **100301** account deleted, and `cron … Authentication failure` (2501) if cron tried to run the job after the lock.

## 6. Case and closure (IRIS, about 10 minutes)

1. **Merge:** the 40112/100209 alert into a new case, then the others into that **existing** case (IRIS 2.4.29 bug); later live alerts from the removal go into it too.
2. **IOCs** (merging into an existing case imports none): the source IP (`ip-src`), the beacon URL (`url`), the crontab path (`filename`), TLP:AMBER.
3. **Assets:** the host **compromised**.
4. **Evidence:** the crontab, the Velociraptor export and the removal archive, each with size and SHA-256 and where it is stored.
5. **Tasks:** collection and removal, each done with a reason.
6. **Closing note** as a case note: question, answer, timeline, evidence, remediation, separate findings, verdict.
7. Classification **Intrusion: Unprivileged Account Compromise** (privileged if the account could become root); severity **High**; outcome **True positive with impact**; **Close case**.

## Why it's built this way

- **The success is the event that matters.** Wazuh's own 5715 (successful login) is level 3; 40112 catches success after failures, and 100209 catches a single correct login from a known-bad IP, which was invisible before.
- **File monitoring says where and when; the endpoint says what.** 100312 fires 50 ms after `crontab` but carries no content for a new file; the collected crontab does.
- **The network proved the job ran, the host logs counted the runs.** Wazuh never alerts on cron's `CMD` lines; Suricata saw each beacon while the C2 server answered, and `syslog` (collected) lists every run.
- **Collect, then remove, with a hash guard in between,** so what is removed is exactly what was analysed, and an archive makes the removal reversible.

## Lessons from the test run

- **Late unblock, stuck collection and a hung tools VM were the hypervisor, not the tools.** The victim's kernel logged `soft lockup - CPU#1 stuck for …` up to 1,110 s; the agent's `firewall-drop delete` ran the second CPU 1 came back (1,331 s instead of 600 s), and the collection started the second the Velociraptor client reconnected. On the console (`VBoxManage controlvm <vm> screenshotpng`) and in the VM's `VBox.log` (missed heartbeats, `TM: Giving up catch-up attempt`) this shows without logging in. Check those before blaming Wazuh or Velociraptor, and before resetting.
- **An empty `wtmp` and an empty shell history don't mean nobody logged in.**
- **Check every parsed table against its raw file** (`Linux.Sys.Crontab`'s *User* column, `Linux.Syslog.SSHLogin`'s silence).

## Measured on 2026-12-11/12 (scenario 5)

| Metric | Value |
|---|---|
| Time to detect the guessing (network / host 5763) | about 2.4 s / 8.1 s |
| Time to detect the successful login (40112) | 0.24 s |
| Time to detect the persistence (100312) | 0.05 s |
| Phase gap (attack to replay, a RAM constraint of the lab) | about 13 min |
| Time to respond (first replayed alert to approved block) | about 1.5 min |
| Block duration | 1,331 s (600 s configured; vCPU stall) |
| Removal | 1.2 s, verified in Wazuh within 3 s |
| Time to close (first IRIS alert to closed case) | about 73 min (about 31 of them lost to the stalls and the reset of the tools VM) |
| Alerts → level 10+ → approvals → cases | 51 → 25 → 1 (plus 1 declined duplicate) → 1 |
