# Mini SOC: current status (read this first in a new chat)

_Last updated: 2026-12-01 03:10 (Riyadh). **Milestone 3 is done; its commit is waiting for the user.** DFIR-IRIS v2.4.29 runs on soc-tools at https://192.168.56.20:9443. The Wazuh → IRIS integration script is installed and was tested by hand: a lab alert became IRIS alert 1, and a laptop alert was correctly skipped. **It is switched on** (2026-12-01 02:18): lab alerts of level 10 and up now reach IRIS without a hand step. The MISP path passed its test (IRIS alert 2), and a live SSH brute force against soc-tools became IRIS alert 3 about 7 seconds after the first attempt. Milestone 2 (`1dacd8d`) was pushed on 2026-11-30. **The repo is public** (github.com/mSamman01/mini-soc) since 2026-11-30. **Wazuh-SOC and soc-tools are running** (started 2026-12-01 01:20 and 02:00); the other VMs are off. **The Wazuh account fix is done** (2026-12-01): log in as `msamman`; `wazuh` is now a service account only. The fix isn't in a snapshot yet: the newest Wazuh snapshot, `iris-script-2026-11-30`, is from before it, so take one at the next shutdown. **The Wazuh snapshot cleanup is done** (2026-11-30 04:35): its 3 oldest snapshots are deleted, its disk files shrank from 116.6 GB to 59.7 GB, and C: has 108.0 GB free. **The IRIS tour is done** (alerts triaged, alert 2 escalated to case #2, which stays open for milestones 5 and 6; demo case #1 closed). The write-up is [m3-case-management.md](m3-case-management.md). **Next: the numbered list at the bottom (commit, then shut down with snapshots).**_

## Progress

| Milestone | State |
|---|---|
| 0 Plan | ✅ Done 2026-11-22. See [00-plan.md](00-plan.md) |
| 1 Network visibility (Suricata → Wazuh) | ✅ Done 2026-11-24. See [m1-network-visibility.md](m1-network-visibility.md) |
| 2 Threat intel (MISP → Wazuh) | ✅ Done 2026-11-29 (commit `1dacd8d`, pushed 2026-11-30). See [m2-threat-intel.md](m2-threat-intel.md) |
| 3 Case management (DFIR-IRIS) | ✅ Done 2026-12-01 (commit by the user pending). See [m3-case-management.md](m3-case-management.md) |
| 4–9 | Not started |

Every change made to the lab, with its reason and how to undo it: [changelog.md](changelog.md) (milestone 3 rows are already in it). Incident write-ups: [incidents/](incidents/).

**Uncommitted in the repo (for the milestone 3 commit):** everything from milestone 3: `git --no-optional-locks status` lists it. The secret scan ran on 2026-12-01 (see Routines).

## Lab inventory (host-only network 192.168.56.0/24, DHCP only hands out .150–.254)

| Machine | IP | Resources | What runs there | Login |
|---|---|---|---|---|
| Laptop (Lenovo Legion Slim 5, 16 GB, no RAM upgrade) | .1 | About 7.6 GB usable for VMs. C: free 108.0 GB on 2026-11-30, after the snapshot cleanup. **Hibernation off** since 2026-11-30, and Fast Startup with it (undo: `powercfg /h on` in an administrator PowerShell) | Wazuh agent 001 (4.14.10), Sysmon 15.21. Windows Firewall rule "MiniSOC - block inbound from lab network". **Memory Integrity on**, so **VirtualBox runs every VM through Hyper-V** (the slow path). Repo `C:\Users\misse\MiniSOC` | — |
| Wazuh-SOC | **.105** (fixed), hostname `wazuh-manager` | 4 GB, 4 vCPU, 48 GB disk | Wazuh 4.14.10 all-in-one, packages **held**. Indexer memory 1 GB. The manager starts after the indexer (5-minute start limit). **chrony NTP server for the lab.** **Vulnerability detection off since 2026-11-30** (it wrote about 1 GB a minute to disk). **MISP integration:** `/etc/minisoc/` (MISP certificate, root-only API-key headers file), `/usr/local/sbin/misp-cdb-export`, CDB list `etc/lists/misp-ip`, rules 100200–100205 (`misp_ioc_rules.xml`, sha256 `0d3a7435…a148c7`), `misp-cdb-export.timer` (daily 01:00 UTC). **IRIS integration:** `/etc/minisoc/iris-cert.pem`, `/etc/minisoc/iris-api.key` (root:wazuh 640), `/var/ossec/integrations/custom-iris.py` (root:wazuh 750, sha256 `66696ac6…77dfea` since 2026-12-01; the previous version is `/root/custom-iris.py.bak-2026-12-01`); it logs to `/var/ossec/logs/integrations.log`, which contains a few binary bytes, so read it with `grep -a`. Details: [wazuh/manager](../wazuh/manager/README.md) | `msamman` (sudo; password in the password manager). `wazuh` is the service account only: shell `nologin`, password locked, no sudo (2026-12-01). `aegis-feed` (an Aegis leftover) is disabled |
| aegis-victim | .30, MAC `08:00:27:63:54:bf` | 1.5 GB, 2 vCPU, 13 GB disk | Ubuntu 24.04.5, clock in UTC, time from .105. Wazuh agent 002. **Suricata 8.0.8** (ET Open, 53,593 rules, capture on enp0s8). EVE logs every protocol record. **Needs about 3½ minutes after boot before eve.json fills.** Details: [suricata](../suricata/README.md) | `labadmin` |
| Kali | .40, MAC `08:00:27:12:e0:84` (eth1) | 1 GB, no desktop | Attacker. Time from .105 via timesyncd (`virtualbox-guest-utils` masked); first sync about 2 minutes after boot. Its IP is MISP test indicator event 438. Details: [lab-vms/kali](../lab-vms/kali/README.md) | `kali`/`kali` (accepted risk; SSH only from .1) |
| soc-tools | .20 | 2.5 GB, 4 vCPU, 60 GB growing disk (14 GB used, 2026-11-30) | Ubuntu 24.04.5, time from .105, Wazuh agent 003, Docker 29.10.1 + Compose v5.8.0. **MISP 2.5.52** in `/opt/misp-docker` on https://192.168.56.20:8443: **containers stopped since 2026-11-30** (restart policy `unless-stopped`). **DFIR-IRIS v2.4.29** in `/opt/iris-web` on https://192.168.56.20:9443 only: containers app, worker, db, rabbitmq, nginx, about 830 MB RAM. Details: [tools-vm/misp](../tools-vm/misp/README.md), IRIS reference below | `labadmin`; MISP `admin@minisoc.test`; IRIS `administrator` and `msamman` |

## DFIR-IRIS reference (milestone 3)

- **Install:** `/opt/iris-web`, tag `v2.4.29` (commit `340ce040`). `.env` is root 600 with random secrets ([changelog](changelog.md) lists every setting). The override publishes nginx on .20:9443 only ([tools-vm/iris](../tools-vm/iris/docker-compose.override.yml)). Self-signed certificate: SAN IP 192.168.56.20, valid until 2029-03-03, SHA-256 `09:A9:F7:47:…:AB:4B:44:10` (full value in the changelog). The key is root:33 640 because IRIS's nginx runs as www-data (uid/gid 33).
- **Checks:** on soc-tools, `cd /opt/iris-web && sudo docker compose ps` (5 containers up). From Wazuh: `curl -s -o /dev/null -w '%{http_code}\n' --cacert /etc/minisoc/iris-cert.pem https://192.168.56.20:9443/login` should print 200.
- **Accounts:**
  - `administrator`: password changed after the first login; kept in the password manager.
  - `msamman` (Mohammed Samman): group Analysts (standard_user, alerts_read, alerts_write, search_across_cases, customers_read, activities_read), customer IrisInitialClient (#1). API key renewed 2026-11-30 after it appeared in a screenshot.
  - `wazuh-integration`: service account, only in group 4 `Wazuh alert ingestion` (alerts_read and alerts_write), customer #1. Its web login is refused ("Wrong credentials", tested 2026-11-30). It was given a password by mistake; that's harmless. It gets "Permission denied" on `/manage/customers/list`, so least privilege works.
- **IRIS IDs** (read from the API on 2026-11-30):

  | What | IDs |
  |---|---|
  | Alert status | New = 2 |
  | Severity | Medium = 1, Unspecified = 2, Informational = 3, Low = 4, High = 5, Critical = 6 |
  | IOC type | ip-dst = 77, ip-src = 79 |
  | Asset type | Linux – Server = 3, Windows – Computer = 9 |
  | TLP | red 1, amber 2, green 3, clear 4, amber+strict 5 |
  | Customer | IrisInitialClient = 1 |

- **What the integration script does** ([custom-iris.py](../wazuh/manager/integrations/custom-iris.py)):
  - **Scope:** level 10 and up from agents 000, 002 and 003, plus every MISP match. Everything else is logged as `skipped`.
  - **IPs:** Suricata's `src_ip`/`dest_ip`, or `srcip`/`dstip` from Wazuh's own decoders (sshd, syslog). Log-line alerts are described by source IP and the cleaned username (since 2026-12-01).
  - **Severity:** level 15+ → Critical, 12–14 → High, 10–11 → Medium. **Status:** New. **Customer:** 1.
  - **Fields:** tags `wazuh`, `rule-N`, `level-N` and `misp`. IOCs only for IPs that are on the MISP list (TLP:AMBER, tag `misp`). The reporting agent becomes the asset. The full Wazuh alert goes under Source content.
  - **Time:** the event time is sent in UTC, and IRIS shows it unconverted (add 3 hours for Riyadh).
  - **Security:** only validated values go into IRIS fields (IPs are parsed, names are stripped to letters, digits, dots and dashes), because IRIS may still have open stored-XSS CVEs. TLS is verified against the pinned certificate. The key is read from the file and never printed.
- **`ossec.conf` block, applied 2026-12-01** (its own `<ossec_config>` section at the end of the file; backup `ossec.conf.bak-iris-2026-12-01`). `wazuh-integratord` runs as `wazuh`:

  ```xml
  <ossec_config>
    <integration>
      <name>custom-iris.py</name>
      <hook_url>https://192.168.56.20:9443/alerts/add</hook_url>
      <level>10</level>
      <alert_format>json</alert_format>
    </integration>
  </ossec_config>
  ```

- **In IRIS now** (2026-12-01):
  - Alert 1 (rule 2502, the first hand test) and alert 3 (rule 5712, the live SSH test): **Closed**, resolution **Legitimate**, with notes; alert 3 classified *Intrusion-Attempts: Login attempts*.
  - Alert 2 (rule 100202, MISP-path test): **Escalated** into **case #2** "MISP IOC: aegis-victim contacted known-bad 192.168.56.40 (lab test)": owner msamman, severity High, IOC 192.168.56.40 (ip-dst, **TLP:AMBER**), asset aegis-victim (compromise status Unknown), one timeline event linked to both, note group *Investigation* / *Triage findings*.
  - **Case #2 stays open** (the user's decision, 2026-12-01) as the working case for milestones 5 and 6. Its tasks: "Check whether 192.168.56.40 is really malicious" (Done), "Find the process on aegis-victim that made the request (Velociraptor)" (To do, milestone 6), "If confirmed: block 192.168.56.40 on aegis-victim (Wazuh active response)" (To do, milestone 5).
  - IRIS's demo case #1 "Initial Demo": **Closed** 2026-12-01 (closed, not deleted: IRIS uses case #1 as its default). The current case in the top bar is #2.
- **IRIS display quirks:** the alert page shows TLP "-" although the IOC's TLP is stored (the case's IOC tab shows `tlp:amber`). Assets show as `None\aegis-victim` because no domain is sent. The Raw Alert is shown as plain text in a code viewer.

## Snapshots

All taken powered off. The current one of each VM is in **bold**.

- **Wazuh-SOC:** `misp-rules-2026-11-28` → **`iris-script-2026-11-30`** (vulnerability detection off; IRIS certificate, API key and script installed, not switched on).
  - **Cleanup done (2026-11-30, the user's decision):** `baseline-2026-11-22`, `pre-upgrade-4.14.8` and `misp-cdb-2026-11-27` deleted, VM powered off. C: went from 38.4 GB free to 108.0 GB (6.3 GB of that from turning hibernation off). Rows in the [changelog](changelog.md).
  - **Disk files after the cleanup, 59.7 GB in total:**

    | File | Size | Holds |
    |---|---|---|
    | `Wazuh-SOC.vdi` | 44.3 GB | The base (state at `misp-rules-2026-11-28`) |
    | `{d796b57b…}.vdi` | 15.4 GB | 28 → 30 Nov |
    | `{02489e0e…}.vdi` | 0.0 GB | Current state |

  - **Lesson (confirmed 2026-11-30):** VirtualBox only starts a snapshot merge if C: has more free space than the difference file it merges ("Not enough free storage space", shown as E_OUTOFMEMORY). The merge itself needed far less: the base grew only 0.8 GB. Before deleting a snapshot, compare C: free with the size of its child difference file.
- **aegis-victim:** `baseline-2026-11-23`, `pre-suricata`, `suricata-ready` (the clean state after attacks), **`pre-5f-2026-11-28`**
- **Kali:** `baseline-2026-11-23`, `lab-ready-2026-11-23` (**before the NTP fix: don't restore it**), **`lab-ready-2026-11-28`**
- **soc-tools:** `baseline-2026-11-25` → `docker-ready-2026-11-25` → `misp-ready-2026-11-26` → `misp-feeds-2026-11-27` → **`iris-installed-2026-11-30`** (IRIS v2.4.29 on .20:9443, accounts set up, MISP containers stopped). There may also be a pre-IRIS snapshot; check with `snapshot list`.

## Routines

- **VBoxManage:** `C:\Program Files\Oracle\VirtualBox\VBoxManage.exe` (VirtualBox 7.2.6). VM names: `Wazuh-SOC`, `aegis-victim`, `kali-linux-2026.3-virtualbox-amd64`, `soc-tools`.
- **Before a session:** check each VM's state and current snapshot (`showvminfo --machinereadable` `VMState`, `snapshot <vm> list --machinereadable` `CurrentSnapshotName`), free RAM (`(Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory / 1MB`) and C: free (`(Get-PSDrive C).Free / 1GB`). Close Discord, Spotify and other heavy apps.
- **Start (staggered):** Wazuh alone (`startvm "Wazuh-SOC" --type headless`), then wait until `ssh msamman@192.168.56.105 "systemctl is-active wazuh-indexer wazuh-manager wazuh-dashboard chrony"` shows four `active` (3–5 minutes). Only then start the next VM, and only if enough RAM is free (3 GB for soc-tools, 1.5 GB for Kali).
- **After the victim boots:** wait until eve.json grows (`sudo stat -c '%s bytes, modified %y' /var/log/suricata/eve.json`, twice, 20 s apart).
- **After Kali boots:** `timedatectl` must show `System clock synchronized: yes` (about 2 minutes) before an attack.
- **Clock checks:** `timedatectl timesync-status` on the Linux VMs; `sudo chronyc clients` on Wazuh; `w32tm /stripchart /computer:192.168.56.105 /samples:3 /dataonly` on the laptop.
- **Before each attack:**
  1. Snapshot the victim, powered off if possible.
  2. Unplug the NAT adapters of Kali and the victim (`controlvm <vm> setlinkstate1 off`; check `cableconnected1="off"`).
  3. Confirm .30 at layer 2 from Kali: `sudo nmap -sn -PR -n 192.168.56.30` must show `08:00:27:63:54:BF`.
  4. Check Kali's clock and that the victim's eve.json is growing.
  5. Afterwards, plug the NAT adapters back in (`setlinkstate1 on`).
- **Check the prompt before pasting:** command blocks start with a hostname check (`soc-tools`, `wazuh-manager`, `aegis-victim`, `kali`). PowerShell: put `else` on the same line as the closing brace.
- **Multi-line pastes:** bash doesn't run a pasted block until you press **Enter**. A highlighted block that sits still hasn't run. Pastes taller than the window can look scrambled.
- **Long files (scripts, configs):** never paste them into a terminal. Claude writes the file into the repo over the device bridge, then:
  1. `scp <repo file> msamman@192.168.56.105:/tmp/` from PowerShell;
  2. compare `sha256sum` on the VM with the hash Claude gives;
  3. `sudo install -o <owner> -g <group> -m <mode> /tmp/<file> <destination>`.
- **Python in shell blocks:** don't use `\"` inside f-string braces in single-quoted `python3 -c` code. Use string concatenation instead.
- **`sudo` and redirects:** in `sudo cmd < file` or `sudo cmd > file`, your own shell opens the file, not root. Use `sudo cat file | cmd` or `cmd | sudo tee file`. From `msamman`, Wazuh's logs are only readable with `sudo`.
- **Running something as the Wazuh service account:** `sudo -u wazuh <command>` still works with its `nologin` shell, because sudo runs the command directly.
- **If a VM doesn't answer:** check its state (`resume` if paused), take a console screenshot (`controlvm "<vm>" screenshotpng "$env:TEMP\<vm>.png"`), measure its CPU use, read `VBox.log`, and only then `controlvm "<vm>" reset`. See [the 2026-11-27 incident](incidents/2026-11-27-wazuh-hang.md).
- **Stop:** Kali, then the victim, then soc-tools, then Wazuh last, each with `sudo systemctl poweroff` over SSH (Wazuh: `ssh -t msamman@192.168.56.105 "sudo systemctl poweroff"`). Never "Power off". The helper [`lab-vms/laptop/Stop-LabVM.ps1`](../lab-vms/laptop/Stop-LabVM.ps1) shuts a VM down, waits up to 5 minutes, and takes a powered-off snapshot if asked. To run it: `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force` first (affects only that window), then dot-source it.
- **Changing a VM's settings:** only while it's powered off.
- **MISP:** check with `sudo docker compose ps` in `/opt/misp-docker` (it's stopped during milestone 3; start it with `sudo docker compose up -d`). **Admin password:** in the user's password manager, or read in the terminal on soc-tools only, never pasted into the chat.
- **MISP → Wazuh list:** refreshed daily at 01:00 UTC; if MISP is off, the run fails and keeps the old list. Before a manager restart: `sudo /var/ossec/bin/wazuh-analysisd -t`. Rule tests: [wazuh/manager/tests](../wazuh/manager/tests/README.md).
- **Getting files from a VM into the repo:** copy them on the VM into `~/m3-export` (with `sudo cp`, then `chown` to the login user; secrets only as blank templates), `scp` the folder into `MiniSOC\_incoming\` (gitignored), check every file for secrets, then move each file to its place in the repo.
- **Before every push (the repo is public):** Claude scans the whole git history over the device bridge for secret-looking lines, long keys and private keys, and looks at every new screenshot. The 2026-12-01 scan of all 3 commits plus the milestone 3 files was clean: the long strings are file paths, script and rule hashes, the IRIS commit, image digests and a Shuffle advisory URL. None of the 22 IRIS screenshots shows a key or password. Use `git --no-optional-locks` over the bridge: deletes are blocked there, so Git can't remove its own lock files.
- **Upgrading Wazuh:** unhold the packages, upgrade the indexer, then the manager plus the Filebeat module and template, then the dashboard (`--force-confold`), and hold them again. Agents must never be newer than the manager.
- **RAM, measured:**

  | Running | Free RAM | Date |
  |---|---|---|
  | Wazuh alone | 3.06 GB | 2026-11-29 |
  | Wazuh + victim, apps closed | 3.71 GB | 2026-11-28 |
  | Wazuh + soc-tools (MISP running) | 0.58 GB | 2026-11-29 |

  Wazuh + soc-tools + victim + Kali doesn't fit. For attack tests, run Wazuh + victim + Kali with soc-tools off. Wazuh + soc-tools with MISP stopped and IRIS running: 1.87 GB free with Chrome open (2026-12-01).

## Decisions made

- **Memory Integrity stays on** (2026-11-25); slower VMs accepted. **Staggered VM starts** (2026-11-27).
- **Where things run:**
  - Suricata on the victim.
  - Shuffle, MISP and DFIR-IRIS in Docker on soc-tools, and Velociraptor natively there.
  - Shuffle is self-hosted, not cloud, with OpenSearch cut to 512 MB–1 GB.
  - soc-tools gets resized for each milestone.
- **RAM:** 16 GB, no upgrade. Each milestone runs only the VMs it needs.
- **Enrichment:** VirusTotal and AbuseIPDB only get hashes, domains and public IPs. Lab IPs are checked against MISP only.
- **soc-tools:** `labadmin` uses `sudo` only (not in `docker`, removed from `lxd`).
- **MISP** (2026-11-25 to 2026-11-28):
  - Version 2.5.52, pinned. HTTPS on .20:8443 only, with a verified self-signed certificate.
  - Feeds: Feodo and Botvrij.
  - Matching happens through a CDB list inside Wazuh, so detection works with soc-tools off.
  - Alert levels: 12 = MISP IP + Suricata signature, 10 = MISP IP on any other record or an unidentified protocol, 5 = repeat records.
  - Details: [m2-threat-intel.md](m2-threat-intel.md).
- **DFIR-IRIS** (2026-11-30):
  - Version 2.4.29 (latest stable; 2.4.26 has XSS CVEs; the 2.5 beta is excluded).
  - HTTPS on .20:9443 only, with a self-signed certificate that clients pin.
  - MISP's containers stay stopped during milestone 3 to save RAM.
  - **Wazuh creates IRIS *alerts*, not cases:** the analyst triages alerts and merges them into cases.
- **What goes to IRIS (scope A, 2026-11-30):**
  - Level 10 and up from the lab agents 000, 002 and 003, plus every MISP match.
  - **The laptop (001) is left out** until its noisy Sysmon rules are tuned. It makes 40–130 level-10+ alerts a day, mostly rules 61634, 92058 and 92213 (levels 12, 12 and 15).
- **Wazuh vulnerability detection stays off** until it's re-enabled on purpose (2026-11-30).
- **Kali:** `virtualbox-guest-utils` masked so timesyncd runs (2026-11-28).
- **Wazuh-SOC accounts** (2026-12-01): `msamman` is the personal admin and `wazuh` is a service account only. `aegis-feed` is **disabled, not deleted**: its sudoers rule, its SSH key and the Aegis files are in `/root/aegis-archive/` (root 700), and the [changelog](changelog.md) has the restore commands. `/usr/local/sbin/aegis-feed` stays in place.
- **Git:** commits and pushes are made by the user, without a Claude co-author line. The repo is public since 2026-11-30.

## Open items and backlog

- **Wazuh-SOC leftovers to review:** `/home/wazuh/.bash_history` (74 KB, from before 2026-12-01) may hold values typed on the command line: review it as root, then clear it. `/root/wazuh-install-files.tar` holds the passwords the installer generated: check whether the indexer `admin` password was changed after install.
- **IRIS integration limits:**
  - The Raw Alert (Source content) is the full, unvalidated Wazuh alert, including attacker-chosen text such as SSH usernames. IRIS shows it in a code viewer as plain text (seen 2026-12-01). Still to test: a hand-made alert with `<b>marker</b>` in `dstuser`.
  - When soc-tools is off, alerts aren't queued: the script logs `IRIS not reachable` and the alert stays in Wazuh only. That matters for milestone 7, where attack tests run with soc-tools off.
- **Laptop Sysmon noise:** tune rules 61634, 92058 and 92213, then add agent 001 to the IRIS scope.
- **Vulnerability detection:** re-enable it deliberately. Let the feed load once, then take a snapshot, so the difference disk doesn't absorb the churn.
- **IRIS hardening:**
  - Login rate limiting in nginx (CVE-2026-16971 and CVE-2026-18362 have no fix).
  - The HSTS header has a typo (`max-age=31536000: includeSubDomains`).
  - IRIS's public dev root CA is mounted but unused in v2.4.29.
  - Re-check the advisories for the stored-XSS CVEs (CVE-2026-16969, -18360, -18361). They're mitigated by sending only validated values.
  - Pin `rabbitmq:3-management-alpine` in the override to its digest (recorded in [tools-vm/iris/versions.txt](../tools-vm/iris/versions.txt) on 2026-11-30).
  - Browser extensions that read what you type (Grammarly is on in the user's Chrome) send case notes to a third party: turn them off for 192.168.56.20.
- **Disk:** C: free fell from 80.8 GB (2026-11-27) to 38.4 GB (2026-11-30) because the Wazuh-SOC snapshot difference disks grew (116.6 GB in total). The cause, vulnerability detection, is now off, and the snapshot cleanup brought C: back to **108.0 GB free** (2026-11-30). Keep an eye on how big new snapshot difference files get.
- **Hibernation:** turned off on 2026-11-30 to make room for the snapshot merge. Turning it back on (`powercfg /h on`, admin) takes about 6.3 GB.
- **MISP:**
  - Event 438 has no tags: add `tlp:clear` and a lab-test tag.
  - The export key expires 2027-06-01.
  - The admin password was exposed in earlier chats (accepted for the lab).
  - Upgrade to 2.5.53 later.
  - A scan from a MISP IP gives one level-10 alert per port: add a frequency rule in milestone 7, scenario 2.
- **Wazuh stores Suricata's `flow_id` as a decimal string** (`….000000`); strip it when matching (milestone 4).
- **Wazuh VM OS updates:** about 33 packages are waiting, including a kernel. Snapshot first, keep the Wazuh packages held.
- **Suricata:** tune the decoder-event noise (`ICMPv4 unknown code`, `TCP wscale over maximum`) before milestone 7, and schedule `suricata-update`.
- **Later hardening:** an agent enrollment password; SSH keys for `labadmin` on soc-tools, with sshd bound to .20 only; on Wazuh-SOC, SSH keys for `msamman`, `PermitRootLogin no` (now `without-password`) and `DenyUsers wazuh aegis-feed` as a second lock.
- **Metrics:** time to detect was about 5 s for the Nmap scan and about 2 s for the MISP test connection. Live SSH test (2026-12-01): first attempt 23:21:22 UTC, Wazuh rule 5712 at 23:21:25, IRIS alert 3 created at 23:21:28 (3 s from detection to the IRIS queue, 7 s end to end). Measure again in milestone 7.

## Next steps (in order)

1. ~~Push milestone 2~~ (done 2026-11-30) and ~~shut down with snapshots~~ (done 2026-11-30).
2. ~~Finish deleting the old Wazuh snapshots~~ (done 2026-11-30, see Snapshots; hibernation was turned off for it).
3. ~~Fix the Wazuh login account~~ (done 2026-12-01: `msamman` created, `wazuh` locked down, `aegis-feed` disabled; see the changelog).
4. ~~Test the MISP path, and update the script~~ (done 2026-12-01: IRIS alert 2, High, IOC 192.168.56.40 with TLP:AMBER, asset aegis-victim; script sha256 `66696ac6…`).
5. ~~Switch it on~~ (done 2026-12-01: integratord enabled; live test of 10 SSH attempts as `iris-test-nouser` from .1 against .20 gave rule 5712 and IRIS alert 3: Medium, source IP 192.168.56.1, asset soc-tools).
6. ~~IRIS interface tour~~ (done 2026-12-01: alerts triaged and closed, alert 2 escalated to case #2, all case tabs used, demo case #1 closed; see *In IRIS now* above).
7. ~~Milestone 3 docs~~ (done 2026-12-01: [m3-case-management.md](m3-case-management.md), [tools-vm/iris](../tools-vm/iris/README.md) with `iris.example.env` and `versions.txt`, the `ossec.conf` excerpt and the IRIS section in [wazuh/manager](../wazuh/manager/README.md), 22 screenshots, README; secret scan done).
8. **The user commits and pushes milestone 3** (no Claude co-author line), then Claude records the commit hash here.
9. **Shut down with snapshots:** soc-tools first, then Wazuh-SOC, each with `Stop-LabVM.ps1` and a powered-off snapshot (`m3-done-2026-12-01`). The Wazuh account fix and the integration switch-on are in no snapshot yet. Delete `~/m3-export` on soc-tools before its shutdown.
10. **Then milestone 4 (Shuffle).** Before it: decide whether IRIS keeps running during milestone 7's attack tests (alerts aren't queued while soc-tools is off).
