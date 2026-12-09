# Playbook: investigate a Linux endpoint with Velociraptor

_Mini SOC, milestone 6. Tools: DFIR-IRIS, Velociraptor (GUI on `https://192.168.56.20:8889`, laptop only), Wazuh. Used for IRIS case #2 on 2026-12-08/09: [docs/m6-investigation.md](../docs/m6-investigation.md)._

## When this playbook starts

An IRIS case asks a question about an endpoint that the SIEM alone can't answer: which process made a connection, how an account appeared, whether the host is still compromised. The endpoint runs the Velociraptor client (aegis-victim: `C.e750dce14db00dc4`).

## 0. Before you touch the endpoint (5 minutes)

1. **Write the question in the case** (a task): one sentence, for example *"Which process on aegis-victim connected to 192.168.56.40:8080 at 00:17:42 UTC?"*.
2. **Read the raw event**, not just the alert title: the exact time, ports, user and rule. Plausible stories are not evidence.
3. **Snapshot the VM** if it may need changes later. That snapshot is your rollback and your preserved evidence.
4. **Evidence rule: no login on the endpoint** until history and logs are collected. A login writes to `.bash_history`, `auth.log`, `wtmp` and home-folder file times. Check it from outside instead: the client's green dot, its connection on soc-tools (`ss -tn | grep 192.168.56.30`), the Wazuh agent's keep-alive.
5. **RAM:** keep about 0.6 GB free on the laptop with three VMs up (one Chrome tab). Below that the endpoint stalls and collections wait for minutes.

## 1. Volatile state first (order of volatility)

New collection: `Linux.Sys.Pslist` + `Linux.Network.NetstatEnriched`.
- In the collection's notebook, list user-space processes (`WHERE Exe`) and every socket. Judge a process by `Exe` and its hash, not by its command line.
- Look for: a shell or `sshd` session process, anything running from `/tmp`, `/var/tmp`, `/dev/shm`, deleted executables, outbound connections that aren't the lab's own servers.
- `NetstatEnriched` keeps only `LISTEN|ESTAB` by default: an empty result means "no connection now", not "never".

## 2. History and logs

`Linux.Sys.BashHistory`, then filter in the notebook (number the rows with `count()` so you can cite them). History has no timestamps and misses non-interactive commands, so take times from the SIEM.

## 3. The SIEM's record, kept off the endpoint

On Wazuh-SOC, search the alert archive with [`alert-archive-grep.py`](../wazuh/manager/scripts/alert-archive-grep.py): copy it to `/tmp`, check its SHA-256, run it with `sudo /var/ossec/framework/python/bin/python3 /tmp/alert-archive-grep.py '<regex>' [--since YYYY-MM-DD] > /tmp/out.txt`, copy `out.txt` back, remove both files. It's read-only.

## 4. Accounts and persistence (one collection)

`Custom.MiniSOC.AccountAudit` ([YAML](../tools-vm/velociraptor/artifacts/Custom.MiniSOC.AccountAudit.yaml)), `Linux.Sys.Users`, `Linux.Sys.Groups`, `Linux.Ssh.AuthorizedKeys`, `Linux.Sys.Crontab`, `Linux.Sys.Services`, `Linux.Sys.LastUserLogin`. In the notebook answer, for every account: **can it log in, how (password, key), can it become root (sudo group, sudoers rule)?** Anything with a `NOPASSWD` rule, a forced command in a key, an unknown UID 0 or a file in `sudoers.d` is a lead.

Notes: `Linux.Sys.Crontab` uploads the cron files by default. `Linux.Ssh.AuthorizedKeys` has no `User` column in 0.77.4; the owner is in `OSPath`.

## 5. File sweep (metadata only)

`Linux.Search.FileFinder` with:
- `SearchFilesGlob` = `/{etc,home,root,tmp,var/tmp,dev/shm,var/spool/cron,usr/local,opt}/**`
- `LocalFilesystemOnly` = **N** (with Y it read nothing on the LVM victim), `Calculate_Hash` = Y, `Upload_File` = **N**, no time filter
- *Specify Resources*: CPU limit 50

Filter by date and name in the notebook, so a wrong filter costs a notebook edit, not another run on the endpoint. Check `RowsScanned` and the duration before you trust an empty result.

**Before every launch, read the *Review* page** (the request as JSON).

## 6. Collect before you remove

Upload only the files you need to read (scripts, logs, keys), with `Upload_File` = Y and a glob that names them. Check each downloaded file's SHA-256 against step 5. Don't upload files that may hold passwords; record their hash and location instead.

## 7. Decide

Write the verdict in the case: what happened, from which sources, and what is still a risk. Get the owner's decision before removing anything (lock and expire, or delete with an archive). Never decide this alone on someone else's system.

## 8. Remove and verify

Use a reviewed script, not typed commands (example: [`remove-aegis-leftovers.sh`](../lab-vms/aegis-victim/remove-aegis-leftovers.sh)): hostname guard, state before, archive, remove, state after. Run it only if its SHA-256 matches (`sha256sum -c`). Then confirm from the SIEM that the change was recorded.

## 9. Close the case (IRIS)

1. **Note:** question, answer, current state, separate findings, remediation, evidence table (collection IDs, file SHA-256, SIEM searches), verdict.
2. **Tasks:** done or canceled, each with a reason.
3. **Assets:** compromise status.
4. **Status:** for example *Legitimate* for authorised activity, then **Close case**.
5. Add any detection gap you found to the backlog.
