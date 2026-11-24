# Mini SOC: current status (read this first in a new chat)

_Last updated: 2026-11-24, at the end of milestone 1._

## Progress

| Milestone | State |
|---|---|
| 0 Plan | ✅ Done 2026-11-22. See [00-plan.md](00-plan.md) |
| 1 Network visibility (Suricata → Wazuh) | ✅ Done 2026-11-24. See [m1-network-visibility.md](m1-network-visibility.md) |
| **2 Threat intel (MISP)** | **Next** |
| 3–9 | Not started |

Every change made to the lab, with its reason and how to undo it, is in [changelog.md](changelog.md).

## Lab inventory (host-only network 192.168.56.0/24, DHCP only hands out .150–.254)

| Machine | IP | Resources | What runs there | Login |
|---|---|---|---|---|
| Laptop (Lenovo Legion Slim 5, 16 GB, no RAM upgrade) | .1 | ~8 GB free for VMs | Wazuh agent 001 (4.14.10), Sysmon 15.21. Windows Firewall rule "MiniSOC - block inbound from lab network" | — |
| Wazuh-SOC | **.105** (fixed; it stays here because Wazuh's configs and certificates are tied to it) | 4 GB, 4 vCPU, 48 GB disk | Wazuh 4.14.10 all-in-one, packages **held** (`apt-mark`). Indexer memory 1 GB. systemd override: the manager starts after the indexer, with a 5-minute start limit. **chrony NTP server for the lab** | `wazuh` |
| aegis-victim | .30 (netplan `60-lab-static.yaml`) | 1.5 GB, 2 vCPU, 13 GB disk | Ubuntu 24.04.5. Wazuh agent 002 (4.14.10). **Suricata 8.0.8** (ET Open, 53,593 rules, `HOME_NET`=.30, `EXTERNAL_NET`=any, capture on enp0s8, profile low, about 450 MB). eve.json is sent to Wazuh. Logs rotated. Time from .105 | `labadmin` |
| Kali | .40 (NetworkManager) | 1 GB, boots without the desktop | Attacker. Time from .105 | `kali`/`kali` (**accepted risk**). SSH only accepted from .1 |
| soc-tools | .20 (planned) | — | **Not created yet.** Comes in milestone 2 | — |

## Snapshots

- **Wazuh-SOC:** `baseline-2026-11-22`, `pre-upgrade-4.14.8`
- **aegis-victim:** `baseline-2026-11-23`, `pre-suricata`, `suricata-ready` (the clean state to go back to after attacks)
- **Kali:** `baseline-2026-11-23`, `lab-ready-2026-11-23`

## Routines

- **VBoxManage path:** `C:\Program Files\Oracle\VirtualBox\VBoxManage.exe`. Kali's VM name is `kali-linux-2026.3-virtualbox-amd64`.
- **Start:** Wazuh first, wait 60 s, then the other VMs, all with `startvm ... --type headless`. Wazuh is ready about 3 minutes after boot.
- **Stop:** Kali, then the victim, then Wazuh last, each with `controlvm ... acpipowerbutton`. Never "Power off".
- **Before each attack:**
  1. Snapshot the victim. Snapshots taken while it's powered off are best; NTP corrects the clock after a live one.
  2. Unplug the NAT adapter on Kali and the victim: `controlvm <vm> setlinkstate1 off`.
  3. Confirm the target at layer 2: .30 must answer with the MAC `08:00:27:63:54:bf`.
  4. Afterwards, plug the NAT adapters back in.
- **Upgrading Wazuh:** `apt-mark unhold` the packages first. Upgrade in order: indexer, then manager plus Filebeat module and template, then dashboard. Use `--force-confold` and `DPkg::Lock::Timeout`, and hold the packages again afterwards.

## Decisions made

- **Shuffle:** self-hosted on soc-tools, not cloud. OpenSearch memory cut from 3 GB to 512 MB–1 GB.
- **RAM:** 16 GB with no upgrade. Each milestone runs only the VMs and containers it needs, and soc-tools gets resized for each milestone. Milestone 7 runs in two phases: (1) attack, detect, enrich, case, approve, block, with MISP checked through a Wazuh CDB list; (2) investigate with Velociraptor, with Kali off. Real RAM use gets measured in milestones 2–6.
- **Suricata:** runs on the victim, not on a separate sensor. Trade-off: an attacker with root on the victim could tamper with it.
- **Enrichment:** VirusTotal and AbuseIPDB only get hashes, domains and public IPs. Lab IPs are checked against MISP only.
- **Git commits:** made by the user, without a Claude co-author line.

## Open items and backlog

- **Tune Suricata noise:** decoder events `SURICATA ICMPv4 unknown code` and `TCP wscale over maximum` made up 39 of the 51 alerts in the Nmap test. Do this before milestone 7.
- **Keep ET Open rules updated:** schedule `suricata-update`. The victim needs its NAT adapter plugged in for it.
- **Wazuh VM:** at login it says "1 updates could not be installed automatically". Check `/var/log/unattended-upgrades/`.
- **Later hardening:** an agent enrollment password. authd on port 1515 accepts any enrollment from the lab network.
- **Metrics:** measure time-to-detect again with the clocks now in sync, in scenario 2 of milestone 7. About 5 s on 2026-11-23.

## Next: milestone 2 (MISP)

1. **Create the soc-tools VM:**
   - Ubuntu Server 24.04 LTS, with NAT and host-only adapters and the fixed IP 192.168.56.20.
   - 4 vCPU, an 80 GB disk that grows as it fills, and 1.5–2.5 GB RAM for milestone 2.
   - Time from .105 (timesyncd), plus a Wazuh agent.
   - **First ask whether the Ubuntu Server ISO is on the laptop.**
2. **Install Docker Engine and the Compose plugin** from Docker's official repository.
3. **Install MISP with the official misp-docker,** trimmed for the lab: 1 worker per queue, a small database buffer, and no mail or modules containers. Bind it to `192.168.56.20:8443`. Put a strong admin password in `secrets.env`. Check MISP's version against known CVEs before installing.
4. **Turn on the free OSINT feeds,** and add Kali's IP (.40) as a test indicator.
5. **Decide how Wazuh checks MISP:** live API lookups, or a CDB list exported from MISP.
