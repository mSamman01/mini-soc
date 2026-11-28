# Mini SOC: current status (read this first in a new chat)

_Last updated: 2026-11-29 03:10 (Riyadh). **Milestone 2 is done.** MISP's indicators are matched in Wazuh, a real connection to a test indicator was detected in about 2 s, and the alert levels are tuned. The configs, tests, screenshots and write-ups are in the repo for the milestone 2 commit (made by the user). All VMs are off. **Next: milestone 3, DFIR-IRIS.**_

## Progress

| Milestone | State |
|---|---|
| 0 Plan | ✅ Done 2026-11-22. See [00-plan.md](00-plan.md) |
| 1 Network visibility (Suricata → Wazuh) | ✅ Done 2026-11-24. See [m1-network-visibility.md](m1-network-visibility.md) |
| 2 Threat intel (MISP → Wazuh) | ✅ Done 2026-11-29. See [m2-threat-intel.md](m2-threat-intel.md) |
| **3 Case management (DFIR-IRIS)** | **Next** |
| 4–9 | Not started |

Every change made to the lab, with its reason and how to undo it: [changelog.md](changelog.md). Incident write-ups: [incidents/](incidents/).

## Lab inventory (host-only network 192.168.56.0/24, DHCP only hands out .150–.254)

| Machine | IP | Resources | What runs there | Login |
|---|---|---|---|---|
| Laptop (Lenovo Legion Slim 5, 16 GB, no RAM upgrade) | .1 | About 7.6 GB usable for VMs. **C: free 59.3 GB (2026-11-29)**, down from 80.8 GB on 2026-11-27 (see backlog) | Wazuh agent 001 (4.14.10), Sysmon 15.21. Windows Firewall rule "MiniSOC - block inbound from lab network". **Memory Integrity on**, so **VirtualBox runs every VM through Hyper-V** (the slow path), not native VT-x. Clock 0.1 s from .105. Repo `C:\Users\misse\MiniSOC` | — |
| Wazuh-SOC | **.105** (fixed), hostname `wazuh-manager` | 4 GB, 4 vCPU, 48 GB disk | Wazuh 4.14.10 all-in-one, packages **held**. Indexer memory 1 GB. The manager starts after the indexer (5-minute start limit). **chrony NTP server for the lab.** **MISP integration:** `/etc/minisoc/` (certificate, root-only API-key headers file), `/usr/local/sbin/misp-cdb-export`, CDB list `etc/lists/misp-ip` (2,076 entries), rules 100200–100205 in `misp_ioc_rules.xml` (sha256 `0d3a7435…a148c7`), `misp-cdb-export.timer` (daily 01:00 UTC). Test sets in `/home/wazuh`. Details: [wazuh/manager](../wazuh/manager/README.md) | `wazuh` |
| aegis-victim | .30, MAC `08:00:27:63:54:bf` | 1.5 GB, 2 vCPU, 13 GB disk | Ubuntu 24.04.5, clock in UTC, time from .105. Wazuh agent 002. **Suricata 8.0.8** (ET Open, 53,593 rules, capture on enp0s8). EVE logs every protocol record, not only alerts. **Needs about 3½ minutes after boot before eve.json fills.** logrotate daily with `copytruncate`. Details: [suricata](../suricata/README.md) | `labadmin` |
| Kali | .40, MAC `08:00:27:12:e0:84` (eth1) | 1 GB, no desktop | Attacker. **Time from .105 via timesyncd; `virtualbox-guest-utils` masked (2026-11-28)**; first sync about 2 minutes after boot. Timezone America/New_York. Its IP is MISP test indicator event 438. Details: [lab-vms/kali](../lab-vms/kali/README.md) | `kali`/`kali` (accepted risk; SSH only from .1) |
| soc-tools | .20 | 2.5 GB, 4 vCPU, 60 GB growing disk | Ubuntu 24.04.5, time from .105, Wazuh agent 003, Docker 29.10.1 + Compose v5.8.0. **MISP 2.5.52** in `/opt/misp-docker`, on https://192.168.56.20:8443 only; starts with the VM, healthy 5–7 minutes after boot. Boot takes about 4 minutes. Details: [tools-vm/misp](../tools-vm/misp/README.md) | `labadmin`; MISP `admin@minisoc.test` |

## Snapshots

All taken powered off. The current one of each VM is in **bold**.

- **Wazuh-SOC:** `baseline-2026-11-22`, `pre-upgrade-4.14.8`, `misp-cdb-2026-11-27`, **`misp-rules-2026-11-28`** (rules 100200–100205)
- **aegis-victim:** `baseline-2026-11-23`, `pre-suricata`, `suricata-ready` (the clean state after attacks), **`pre-5f-2026-11-28`**
- **Kali:** `baseline-2026-11-23`, `lab-ready-2026-11-23` (**before the NTP fix: don't restore it**), **`lab-ready-2026-11-28`**
- **soc-tools:** `baseline-2026-11-25` → `docker-ready-2026-11-25` → `misp-ready-2026-11-26` → **`misp-feeds-2026-11-27`**

## Routines

- **VBoxManage:** `C:\Program Files\Oracle\VirtualBox\VBoxManage.exe` (VirtualBox 7.2.6). VM names: `Wazuh-SOC`, `aegis-victim`, `kali-linux-2026.3-virtualbox-amd64`, `soc-tools`.
- **Before a session:** check each VM's state and current snapshot (`showvminfo --machinereadable` `VMState`, `snapshot <vm> list --machinereadable` `CurrentSnapshotName`), free RAM (`(Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory / 1MB`) and C: free (`(Get-PSDrive C).Free / 1GB`). Close Discord, Spotify and other heavy apps.
- **Start (staggered):** Wazuh alone (`startvm "Wazuh-SOC" --type headless`), then wait until `ssh wazuh@192.168.56.105 "systemctl is-active wazuh-indexer wazuh-manager wazuh-dashboard chrony"` shows four `active` (3–5 minutes). Only then start the next VM, and only if enough RAM is free (3 GB for soc-tools, 1.5 GB for Kali).
- **After the victim boots:** wait until eve.json grows (`sudo stat -c '%s bytes, modified %y' /var/log/suricata/eve.json`, twice, 20 s apart).
- **After Kali boots:** `timedatectl` must show `System clock synchronized: yes` (about 2 minutes) before an attack.
- **Clock checks:** `timedatectl timesync-status` on the Linux VMs; `sudo chronyc clients` on Wazuh (.30, .40 and .20 should be listed); `w32tm /stripchart /computer:192.168.56.105 /samples:3 /dataonly` on the laptop.
- **Before each attack:**
  1. Snapshot the victim, powered off if possible.
  2. Unplug the NAT adapters of Kali and the victim (`controlvm <vm> setlinkstate1 off`; check `cableconnected1="off"`; a reboot from inside doesn't plug it back in).
  3. Confirm .30 at layer 2 from Kali: `sudo nmap -sn -PR -n 192.168.56.30` must show `08:00:27:63:54:BF`.
  4. Check Kali's clock and that the victim's eve.json is growing.
  5. Afterwards, plug the NAT adapters back in (`setlinkstate1 on`).
- **Check the prompt before pasting:** command blocks start with a hostname check (`soc-tools`, `wazuh-manager`, `aegis-victim`, `kali`). PowerShell: put `else` on the same line as the closing brace.
- **If a VM doesn't answer:** check its state (`resume` if paused), take a console screenshot (`controlvm "<vm>" screenshotpng "$env:TEMP\<vm>.png"`), measure its CPU use, read `VBox.log`, and only then `controlvm "<vm>" reset`. Afterwards check the services, the disk checks and `journalctl -b -1 -n 15`. See [the 2026-11-27 incident](incidents/2026-11-27-wazuh-hang.md).
- **Stop:** Kali, then the victim, then soc-tools, then Wazuh last, each with `sudo systemctl poweroff` over SSH (Wazuh: `ssh -t wazuh@192.168.56.105 "sudo systemctl poweroff"`). Never "Power off". The helper [`lab-vms/laptop/Stop-LabVM.ps1`](../lab-vms/laptop/Stop-LabVM.ps1) shuts a VM down, waits up to 5 minutes, and takes a powered-off snapshot if asked.
- **Changing a VM's settings:** only while it's powered off.
- **MISP:** check with `sudo docker compose ps` in `/opt/misp-docker` and `curl … /users/login` (expect 200); command line with the `cake()` helper. See [tools-vm/misp](../tools-vm/misp/README.md). **Admin password:** in the user's password manager; otherwise `sudo grep '^ADMIN_PASSWORD=' /opt/misp-docker/.env | cut -d= -f2-` on soc-tools, read in the terminal only, never pasted into the chat.
- **MISP → Wazuh list:** refreshed daily at 01:00 UTC; if MISP is off the run fails and keeps the old list. Refresh by hand: `sudo systemctl start misp-cdb-export.service`; check with `journalctl -u misp-cdb-export.service -n 20`. Before a manager restart: `sudo /var/ossec/bin/wazuh-analysisd -t`. Rule tests: [wazuh/manager/tests](../wazuh/manager/tests/README.md). Recent MISP alerts: `sudo python3 misp-alerts.py 30` ([script](../wazuh/manager/scripts/misp-alerts.py)).
- **Getting files from a VM into the repo:** copy them on the VM into `~/m2-export` (for example; with `sudo cp`, then `chown` to the login user; secrets as blank templates only), `scp` the folder into `MiniSOC\_incoming\` (gitignored), check every file for secrets, then move each file to its place in the repo.
- **Upgrading Wazuh:** unhold the packages, upgrade the indexer, then the manager plus the Filebeat module and template, then the dashboard (`--force-confold`), and hold them again. Agents must never be newer than the manager.
- **RAM, measured:**

  | Running | Free RAM | Date |
  |---|---|---|
  | Wazuh alone | 3.6 GB | 2026-11-27 |
  | Wazuh alone | 3.06 GB | 2026-11-29 |
  | Wazuh + victim, apps closed | 3.71 GB | 2026-11-28 |
  | Wazuh + soc-tools | 2.3 GB | 2026-11-27 |
  | Wazuh + soc-tools | **0.58 GB** | 2026-11-29 |

  On 2026-11-29 the Claude desktop app used 1.56 GB and `vmmem` (probably the app's own Linux workspace) about 0.6 GB. Wazuh + soc-tools + victim + Kali doesn't fit. For attack tests, run Wazuh + victim + Kali with soc-tools off.

## Decisions made

- **Memory Integrity stays on** (2026-11-25); slower VMs accepted.
- **Staggered VM starts** (2026-11-27).
- **Where things run:** Suricata on the victim. Shuffle, MISP and DFIR-IRIS in Docker on soc-tools, Velociraptor natively there. Shuffle is self-hosted, not cloud, with OpenSearch cut to 512 MB–1 GB. soc-tools gets resized for each milestone.
- **RAM:** 16 GB, no upgrade. Each milestone runs only the VMs it needs. Milestone 7 runs in two phases: (1) attack → detect → enrich → case → approve → block, with MISP checked through the Wazuh list; (2) investigation with Velociraptor, with Kali off.
- **Enrichment:** VirusTotal and AbuseIPDB only get hashes, domains and public IPs. Lab IPs are checked against MISP only.
- **soc-tools:** `labadmin` uses `sudo` only (not in `docker`, removed from `lxd`).
- **MISP** (2026-11-25 to 2026-11-27): version 2.5.52 pinned; HTTPS only on .20:8443 with a self-signed certificate that clients verify (never switch checks off); feeds Feodo (auto-publish) and Botvrij, *Your organisation only*; an enabled warning list means "never a reason to alert" (private, cloud and VPN ranges stay off). Details: [tools-vm/misp](../tools-vm/misp/README.md).
- **MISP → Wazuh** (2026-11-27): a CDB list inside Wazuh so detection works with soc-tools off; only published, IDS-flagged IPs with warning lists applied; a Read Only service account with a read-only key limited to .105; a daily export that fails safe. Live lookups come from Shuffle in milestone 4.
- **MISP alert levels** (2026-11-28): 12 = MISP IP + Suricata signature (signature name in the title); 10 = MISP IP on any other record, or a flow with an unidentified protocol; 5 = records that repeat one already alerted on (`fileinfo`, `flow` of an identified protocol). Levels come from the record itself, not from arrival order. Shuffle and IRIS will group a connection's alerts (`flow_id` or IP pair); their threshold is planned at **level 10**.
- **Kali:** `virtualbox-guest-utils` masked so timesyncd runs (2026-11-28).
- **Git commits:** made by the user, without a Claude co-author line.

## Open items and backlog

- **Disk:** C: free fell from 80.8 GB (2026-11-27) to 59.3 GB (2026-11-29). VM folders on 2026-11-29: Wazuh-SOC **102.5 GB** (48 GB disk plus four snapshots' difference disks), Kali 28.5 GB, soc-tools 11.9 GB, aegis-victim 6.9 GB. Deleting old Wazuh snapshots (`baseline-2026-11-22`, `pre-upgrade-4.14.8`) would probably free a lot, but it can't be undone: **the user decides**, with the VM powered off.
- **MISP alerts for scans:** a scan from a MISP IP gives one level-10 alert per probed port. Add a frequency rule in milestone 7, scenario 2, before Shuffle reacts to level 10 and up.
- **MISP event 438 has no tags:** add `tlp:clear` and a lab-test tag.
- **Wazuh stores Suricata's `flow_id` as a decimal string** (`….000000`); strip it when matching (milestone 4).
- **MISP export key expires 2027-06-01:** renew it before then (same limits), update the headers file on Wazuh, delete the old key.
- **MISP admin password:** exposed in earlier chats (2026-11-26, 2026-11-27). Accepted for the lab; rotate it before MISP is used for anything else.
- **MISP 2.5.53:** upgrade later (change `CORE_RUNNING_TAG`, `docker compose pull -q && docker compose up -d`).
- **Watch Redis memory on soc-tools:** 132 MB after the 9 warning lists.
- **Wazuh-SOC tuning, only if it hangs again:** 2 vCPUs, storage controller, paravirtualization provider. Still unknown: what paused it on 2026-11-27.
- **VM speed under Hyper-V (optional):** `virtio` network adapters instead of e1000.
- **Wazuh VM OS updates:** about 33 packages waiting (2026-11-25), including a new kernel. Snapshot, `apt full-upgrade` with the Wazuh packages held, reboot, check the services.
- **Tune Suricata noise** before milestone 7: the decoder events `SURICATA ICMPv4 unknown code` and `TCP wscale over maximum` were 39 of 51 alerts in the Nmap test.
- **Keep ET Open rules updated:** schedule `suricata-update` (needs the victim's NAT adapter).
- **Later hardening:** an agent enrollment password (authd accepts any enrollment from the lab network); SSH keys for `labadmin` on soc-tools, and sshd bound to .20 only.
- **Metrics:** time to detect was about 5 s for the Nmap scan (2026-11-23) and about 2 s for the MISP test connection (2026-11-28). Measure again in milestone 7.

## Next: milestone 3 (DFIR-IRIS)

Goal: DFIR-IRIS running on soc-tools, and Wazuh alerts at or above a chosen level (planned: 10) automatically become IRIS alerts or cases.

Before installing, per the plan ([00-plan.md](00-plan.md), sections 5, 6 and 10):

1. **Version and vulnerabilities:** the plan picked DFIR-IRIS v2.4.29 (not 2.4.26, which has stored-XSS CVEs, and not the 2.5.0 beta) and said to re-check the GitHub security advisories at milestone 3. Check what the latest stable release is now and what's still open.
2. **RAM:** the plan runs Wazuh + soc-tools at about 1.5 GB (IRIS) + the victim. Decide whether MISP's containers stay stopped during milestone 3, and resize soc-tools while it's powered off.
3. **Where it listens:** https on `192.168.56.20:9443` only; one analyst account with a strong password, kept in the password manager and in the gitignored `secrets.env`.
4. **The Wazuh → IRIS link:** decide the alert level (planned 10) and how alerts reach IRIS (a Wazuh integration script or a webhook), then test it with a replayed alert before any attack.
5. Snapshot soc-tools before the install (`misp-feeds-2026-11-27` is the current one).
