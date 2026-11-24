# Mini SOC: Milestone 0 Plan

_Version 2, 2026-11-22. Planned for 16 GB of RAM, with no upgrade. RAM figures marked "est." are estimates until we measure them._

## 1. Goal

Get one alert through the whole SOC process: **detect → enrich → open a case → investigate → respond → close**. Use only open-source tools, running on one 16 GB laptop.

## 2. Architecture

```mermaid
flowchart LR
    subgraph LAB["Host-only lab network 192.168.56.0/24 · no inbound access from the internet"]
        KALI["Kali · attacker<br/>.40"]
        subgraph VIC["aegis-victim · .30"]
            SUR["Suricata IDS"]
            AG2["Wazuh agent 002"]
            VCL["Velociraptor client"]
        end
        subgraph WZ["Wazuh-SOC · .105"]
            WM["Wazuh manager"]
            WI[("Wazuh indexer")]
            WD["Wazuh dashboard"]
        end
        subgraph TL["soc-tools · .20 · Docker"]
            SH["Shuffle SOAR"]
            MP["MISP"]
            IR["DFIR-IRIS"]
            VR["Velociraptor server"]
        end
        LAP["Laptop host · .1<br/>Wazuh agent 001 + Sysmon<br/>monitored, never a target"]
    end
    VT(["VirusTotal"])
    AB(["AbuseIPDB"])
    DC(["Discord"])

    KALI -- "1 attack" --> VIC
    SUR -- "eve.json" --> AG2
    AG2 -- "2 events" --> WM
    LAP -- "events" --> WM
    WM --> WI --> WD
    WM -- "3 alert webhook" --> SH
    SH -- "4 lookup" --> MP
    SH -- "4 hashes, public IPs" --> VT
    SH -- "4 public IPs" --> AB
    SH -- "4 case + enrichment" --> IR
    SH -- "notify" --> DC
    VR <-->|"5 evidence"| VCL
    SH -- "6 after my approval" --> WM
    WM -- "6 active response: block IP" --> AG2
```

**How an alert moves through the lab:**
1. **Attack:** Kali attacks aegis-victim. The victim is the only target.
2. **Collection:** Suricata watches the victim's network interface. The victim's Wazuh agent sends Suricata's alerts (`eve.json`) and the system logs to the Wazuh manager.
3. **Detection:** Wazuh matches the events against its rules and raises alerts. Alerts at or above the level we choose go to Shuffle by webhook (and to IRIS as alerts, from milestone 3).
4. **Enrichment:** Shuffle pulls out the IPs, hashes and domains. It checks all of them against MISP. It checks hashes, domains and public IPs against VirusTotal, and public IPs against AbuseIPDB. It writes the results into the IRIS case and notifies me on Discord.
5. **Investigation:** I work the case in IRIS and collect evidence from the victim with Velociraptor.
6. **Response:** Shuffle waits for my approval (its User Input step), then calls the Wazuh API to block the attacking IP on the victim. Only the victim, never the laptop.
7. **Close:** I close the case in IRIS. The timestamps give time-to-detect and time-to-close.

## 3. Where each tool runs

| VM | Role | Runs | Host-only IP | RAM | vCPU |
|---|---|---|---|---|---|
| Laptop (host) | Monitored endpoint | Wazuh agent 001, Sysmon | 192.168.56.1 | — | — |
| Wazuh-SOC | SIEM | Wazuh 4.14 all-in-one | 192.168.56.105 (fixed, was DHCP) | 4 GB | 4 |
| soc-tools (new) | SOAR, threat intel, cases, forensics | Docker: Shuffle, MISP, DFIR-IRIS. Native: Velociraptor server. Wazuh agent | 192.168.56.20 | 1.5–3.25 GB, resized per milestone | 4 |
| aegis-victim | Target | Suricata 8, Wazuh agent 002, Velociraptor client | 192.168.56.30 | 1.25–1.5 GB | 2 |
| Kali | Attacker | nmap, hydra, netcat, python http.server | 192.168.56.40 | 1 GB, no desktop | 2 |

**Disk:** soc-tools gets an 80 GB disk that grows as it fills. The laptop has 123 GB free and the Wazuh VM has 24 GB free (as of 2026-11-22).

**Design decisions:**
- **One tools VM with Docker**, not one VM per tool. All the tools share one OS, which is the cheapest option in RAM. Each tool is its own Compose project, so we start only what a milestone needs.
- **Shuffle is self-hosted** (decided in step 3). Alerts stay inside the lab, and the on-prem version has the User Input (approval) step for free. Its OpenSearch database memory goes from the default 3 GB down to about 1 GB.
- **Suricata runs on aegis-victim** and watches the victim's own host-only interface. It's the cheapest placement: no extra VM, and it only runs when the victim is on. Every scenario targets the victim, so it sees all the attack traffic.
  - Trade-offs: it misses traffic that never touches the victim, and an attacker with root on the victim could tamper with it.
  - A real SOC uses a separate sensor on a SPAN port or network tap. That's a stretch goal if RAM allows.
- **Velociraptor is installed natively** with the official `.deb` package, which is how the project ships it.
- **Kali runs without its desktop** (console mode) on 16 GB. The attack tools don't need a GUI, and the change can be undone with one command.

## 4. Network

- **One host-only network**, 192.168.56.0/24. The laptop is 192.168.56.1.
- **Fixed IPs** (see the table above). Wazuh keeps .105, because its indexer, Filebeat, dashboard and manager configs were all installed with that IP, and its TLS certificates most likely were too. Moving it would mean generating new certificates. The other VMs get fixed IPs below .100.
- **DHCP moves to .150–.254**, so VirtualBox's DHCP server can never hand out .105 or another lab address. DHCP stays on for temporary VMs.
- **NAT adapters** stay on each VM for outbound updates, threat-intel feeds and API lookups. No VM has any port forwarding (checked 2026-11-22).
- **During attacks**, unplug the NAT adapter on Kali and the victim, so attack traffic can't leave the lab: `VBoxManage controlvm "<vm>" setlinkstate1 off`. The EICAR test file is served from Kali, not downloaded from the internet.
- **Every VM uses UTC**, and every lab VM gets its time from the Wazuh VM (chrony NTP server, UDP 123), so timelines and time-to-detect line up even with the NAT adapters unplugged.

**Ports** (only reachable from the host-only network):

| Host | Port | Service |
|---|---|---|
| 192.168.56.105 | 443 | Wazuh dashboard |
| 192.168.56.105 | 1514 / 1515 | Agent events / agent enrollment |
| 192.168.56.105 | 55000 | Wazuh API (Shuffle uses it for active response) |
| 192.168.56.105 | 123/udp | Lab NTP server (chrony) |
| 192.168.56.20 | 3443 | Shuffle UI and webhooks |
| 192.168.56.20 | 8443 | MISP |
| 192.168.56.20 | 9443 | DFIR-IRIS |
| 192.168.56.20 | 8889 | Velociraptor GUI |
| 192.168.56.20 | 8000 | Velociraptor client connections |

By default, Docker publishes ports on every network interface and goes around the `ufw` firewall. So each Compose file binds its ports to `192.168.56.20` explicitly. The databases and Shuffle's OpenSearch aren't published at all.

## 5. RAM budget (16 GB laptop, no upgrade)

**Measured:**
- About 8.0 GB is available for VMs, with a browser and the Claude app open. With Wazuh running and using 3.9 GB, 4.1 GB was still available.
- No WSL or Docker Desktop VM is running on the laptop.
- After boot, Wazuh uses about 2.5 GB of its 4 GB.
- Closing the Claude desktop app during the heaviest runs, and using claude.ai in the browser instead, should free about another 0.7 GB (est.).

**Ground rules:**
- Only the VMs and containers a step needs are switched on. Each tool on soc-tools is its own Compose project, so `docker compose stop` gives its RAM back.
- soc-tools is resized while it's powered off (`VBoxManage modifyvm soc-tools --memory <MB>`) to match what will run.
- Kali runs without its desktop and is shut down as soon as the attack is over.

**Trimmed for the lab:**
- **Shuffle:** OpenSearch memory set to 512 MB instead of the default 3 GB.
- **MISP:** 1 worker per queue instead of 5, and a smaller database buffer. The mail and misp-modules containers are off, because Shuffle only needs MISP's REST API.
- **Suricata:** only the rule categories our scenarios need.

**Estimated** use inside soc-tools after trimming: OS and Docker 0.4 GB · Shuffle 1.1 GB · MISP 0.9 GB · IRIS 0.8 GB · Velociraptor 0.15 GB. We replace these with measured numbers as each tool comes up.

| Milestone | Running | Est. total | Fits in ~8 GB? |
|---|---|---|---|
| 0 Plan | Wazuh | 4 GB | ✅ |
| 1 Suricata | Wazuh, victim, Kali | 6.5 GB | ✅ |
| 2 MISP | Wazuh, tools at 1.5 GB (MISP), victim | 7 GB | ✅ |
| 3 IRIS | Wazuh, tools at 1.5 GB (IRIS), victim | 7 GB | ✅ |
| 4 Automation | Wazuh, tools at 3.25 GB (Shuffle, MISP, IRIS). While building, test alerts come from the laptop's agent or replayed sample alerts. The victim joins only for the final test | 7.25 GB (8.75 GB with the victim) | ✅ (⚠️ for the final test) |
| 5 Response | Wazuh, tools at 1.75 GB (Shuffle), victim, Kali | 8.25 GB | ⚠️ |
| 6 Investigation | Wazuh, tools at 1.5 GB (Velociraptor, IRIS), victim | 7 GB | ✅ |
| 7 Scenarios | Two phases, see below | 7.75–8.75 GB | ⚠️ |
| 8–9 Metrics, publish | Wazuh, tools as needed | ≤ 8 GB | ✅ |

**Milestone 7: each scenario runs in two phases**
1. **Attack → detect → enrich → case → approve → block.** Running: Wazuh (4 GB), the victim (1.25 GB), Kali (1 GB) and soc-tools with Shuffle and IRIS (2.5 GB), about 8.75 GB in total. To make it fit:
   - Close the Claude desktop app during the run.
   - Copy MISP's indicators into a Wazuh CDB list, a lookup list that Wazuh checks itself. Known-bad IPs then still get flagged while the MISP containers are off. Real SOCs often push indicators into the SIEM this way, too.
   - If it's still too tight, trim Wazuh to 3.5 GB, but only if the measurements from milestones 1–6 show there's room.
2. **Investigate → close.** Shut Kali down and start Velociraptor. Running: Wazuh, the victim and soc-tools, about 7.75 GB.

We settle the exact run plan for each scenario after measuring real RAM use in milestones 1–6.

## 6. Versions and known vulnerabilities (checked 2026-11-22)

| Tool | What we install | Why |
|---|---|---|
| Wazuh | **Done 2026-11-23:** upgraded 4.14.8 → 4.14.10 (released 5 Nov 2026). The packages are held, so apt can't upgrade them by accident | 4.14.9 (14 Oct 2026) fixes issues in wazuh-remoted and wazuh-authd and adds compiler hardening to the Linux binaries |
| Suricata | Latest 8.0.x from the official OISF PPA | Suricata 7 is end of life, and the 2026 releases of 8.0 fixed many CVEs |
| MISP | Latest official misp-docker images | The default login is `admin@admin.test` / `admin`, so change it at first login. Lower the worker counts (5 of each by default) to save RAM |
| DFIR-IRIS | v2.4.29, the latest stable (10 Aug 2026). Not 2.4.26, and not the 2.5.0 beta | 2.4.26 has stored-XSS CVEs (CVE-2026-16969, CVE-2026-18360, CVE-2026-18361). Versions before 2.4.28 have file-upload and GraphQL authorization CVEs. The 2.4.29 notes say it fixes "a set of security vulnerabilities" but don't name them, so we re-check the GitHub advisories at milestone 3. Mitigations: one analyst account, reachable only on the host-only network |
| Shuffle | A version newer than 2.2.1 | CVE-2026-92716: cross-tenant API-key reset. It needs several organizations, so the risk is low in a one-organization lab |
| Velociraptor | 0.77.3 or newer | 0.77.3 fixes several CVEs |

We re-check each tool for vulnerabilities right before installing it.

## 7. Accounts and API keys (all free)

| Service | Used for | Free limit | Note |
|---|---|---|---|
| VirusTotal (Public API) | Reputation of hashes, domains and public IPs | 4 requests/min, 500/day | Not allowed in commercial products, which is fine for a personal lab |
| AbuseIPDB | Reputation of public IPs | 1,000 checks/day | — |
| Discord webhook | Notifications | — | The webhook URL is a secret |

Lab IPs (192.168.56.x) are private, so VirusTotal and AbuseIPDB know nothing about them. The Shuffle workflow checks lab IPs against MISP only. It sends only hashes, domains and public IPs to VirusTotal and AbuseIPDB, which also keeps us inside the free limits. The EICAR file's hash makes a good VirusTotal test.

## 8. Repo and folder layout

`C:\Users\misse\MiniSOC` → `github.com/mSamman01/mini-soc`. The repo stays private until milestone 9.

```
MiniSOC/
├── README.md
├── .gitignore                  # secrets.env, .env, *.key, *.pem, exports/
├── secrets.example.env         # variable names only, no values
├── docs/
│   ├── 00-plan.md              # this file
│   ├── diagrams/
│   └── screenshots/
├── wazuh/
│   ├── manager/                # ossec.conf snippets, local rules, integrations, systemd override
│   └── agents/
├── lab-vms/                    # aegis-victim and Kali network configs
├── suricata/                   # suricata.yaml changes, local.rules
├── tools-vm/
│   ├── shuffle/                # docker-compose.yml, .env.example
│   ├── misp/
│   ├── iris/
│   └── velociraptor/
├── shuffle-workflows/          # exported workflow JSON (check for secrets before committing)
├── playbooks/                  # one playbook per scenario
├── scenarios/                  # attack commands, expected detections, evidence
└── metrics/
```

**Secrets:** real values go in `secrets.env`, which is gitignored. `secrets.example.env` lists only the variable names. Keep the passwords in a password manager as well. Before the repo goes public, scan the entire git history for secrets with gitleaks.

## 9. Safety guardrails

- **Accepted risk:** Kali keeps its default `kali`/`kali` login, because it's a lab machine on the host-only network only. Compensating control: Kali's SSH only accepts that user from the laptop (192.168.56.1).
- **The only attack target is aegis-victim (192.168.56.30).** Confirm the IP before every attack. Never scan the whole /24, because it includes the laptop.
- **Windows Firewall:** at milestone 1, check that Windows treats the VirtualBox host-only adapter as a Public network, which blocks inbound connections.
- **Active response** runs only on agent 002 (the victim), never on agent 001 (the laptop), and only after I approve it in Shuffle.
- **Snapshots:** take one before each milestone. Snapshot the victim in a clean state before every attack, and revert to it afterwards.
- **Shutting down:** shut VMs down properly (`sudo shutdown now` or the ACPI power button), never with "Power off".
- **Boot time:** Wazuh needs about 3 minutes after boot. The indexer takes about 2 minutes, then the manager takes about 1 minute; a systemd override allows up to 5 minutes.

## 10. Open decisions

- **Milestone 7 run plan:** settled after we measure real RAM use in milestones 1–6. Can Wazuh drop to 3.5 GB? Does the victim fit in 1.25 GB?
- **How Wazuh checks MISP (milestone 2):** look each alert up live through MISP's API, or copy MISP's indicators into a Wazuh CDB list.
- **Which Wazuh alert level** creates IRIS alerts (milestone 3).
- **Notification channel:** Discord by default, or Telegram.

## 11. What's left in milestone 0

1. Remove the old Shuffle integration from the Wazuh manager.
2. Apply the fixed-IP plan: make Wazuh's .105 fixed (netplan) and move DHCP to .150–.254. The victim and Kali get their fixed IPs in milestone 1, and soc-tools gets its IP when it's created.
3. Create the repo skeleton and `.gitignore`, and commit this plan.

## Sources

- Wazuh 4.14.9 release notes: https://documentation.wazuh.com/current/release-notes/release-4-14-9.html
- Shuffle docker-compose.yml: https://github.com/Shuffle/Shuffle/blob/main/docker-compose.yml
- Shuffle triggers (on-prem vs. cloud/hybrid): https://github.com/shuffle/shuffle-docs/blob/master/docs/triggers.md
- Shuffle CVE-2026-92716: https://www.vulncheck.com/advisories/shuffle-through-2.2.1-api-key-reset-cross-tenant-privilege-escalation
- DFIR-IRIS releases: https://github.com/dfir-iris/iris-web/releases
- DFIR-IRIS stored XSS advisory: https://seclists.org/oss-sec/2026/q3/335
- MISP Docker: https://github.com/MISP/misp-docker
- Velociraptor downloads: https://docs.velociraptor.app/downloads/
- Suricata 8.0.6 / 7.0.17 release: https://forum.suricata.io/t/suricata-8-0-6-and-7-0-17-released/6391
- VirusTotal Public API limits: https://docs.virustotal.com/docs/public-vs-premium-api
- AbuseIPDB FAQ: https://www.abuseipdb.com/faq.html
