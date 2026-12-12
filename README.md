# Mini SOC

**One alert, the whole SOC process: detect → enrich → open a case → investigate → respond → close.** Built from six open-source tools on a 16 GB laptop, and run end to end against four attack scenarios, each with a playbook and measured times.

![The SOC view dashboard in Wazuh: attacks on an ATT&CK timeline, every containment action, the incident metrics and where the alert volume comes from](docs/screenshots/m8-1-soc-view-dashboard.png)

**Status:** all ten milestones (0–9) are done; this is release **v1.0** (2026-12-12). Current state: [docs/status.md](docs/status.md) · plan: [docs/00-plan.md](docs/00-plan.md) · every change made to the lab, with its rollback: [docs/changelog.md](docs/changelog.md).

## At a glance

- **Measured over the four scenarios:** detected in 0.07–2.4 s, the attacker blocked 1.5–3.2 min after the IRIS alert (after a human approval), cases closed in 28–73 min ([metrics](docs/m8-metrics.md)).
- **Human in the loop:** nothing is blocked without the analyst's approval in Shuffle, and four independent locks keep a block away from everything but the victim VM ([why](docs/diagrams/README.md#4-why-a-block-cant-reach-the-laptop)).
- **Lab only:** a host-only network, nothing reachable from the internet; the attacks only ever target a throwaway VM, the "malware" is the EICAR test file, and the "malicious IP" is the attacker VM's lab address, added to MISP as a test indicator.

## The tools

**The SOC stack** (all open source):

| Tool | What it is | Its job in this lab | Version | Runs on |
|---|---|---|---|---|
| [Wazuh](https://wazuh.com) | A security platform that works as a SIEM (security information and event management) and XDR. Agents on the endpoints send logs and system events to a central manager, which decodes them and matches them against rules; an OpenSearch-based indexer stores the alerts, and a web dashboard searches and charts them. Its *active response* can run a script on an agent when told to | The SIEM: collects the logs of the victim, the tools VM and the laptop, runs the stock and the lab's own rules, sends every alert of level 10 or more to IRIS and Shuffle, and carries out the approved block | 4.14.10 | Wazuh-SOC VM (4 GB, 4 vCPU) |
| [Suricata](https://suricata.io) | A network intrusion detection system (IDS) from the OISF. It inspects network traffic against signature rules and writes alerts and protocol records (flows, HTTP, DNS, TLS, files) as JSON in `eve.json` | Watches the victim's network interface with the Emerging Threats Open rules; the victim's Wazuh agent ships its `eve.json` to Wazuh | 8.0.8 | the victim VM |
| [MISP](https://www.misp-project.org) | A threat-intelligence platform (originally the *Malware Information Sharing Platform*). It stores indicators of compromise (IPs, domains, file hashes) grouped in events, imports free OSINT feeds, and shares them with other tools through its API | Holds the OSINT feeds and the lab's test indicator (Kali's IP). Its IP indicators are exported to Wazuh every day, and Shuffle looks indicators up in it | 2.5.52 | soc-tools VM, Docker |
| [Shuffle](https://shuffler.io) | A SOAR platform (security orchestration, automation and response). Workflows built in a visual editor connect tools through *apps* (each wraps an API), start on triggers such as a webhook, and can pause for a person's decision (*User Input*) | Runs the workflow `minisoc-enrich`: parses each alert, looks up its IPs, hashes and domains, comments the verdict in IRIS, notifies Discord and, after the analyst approves, asks Wazuh to block the attacker | 2.3.0 | soc-tools VM, Docker |
| [DFIR-IRIS](https://dfir-iris.org) | A collaborative incident-response platform. Incoming alerts are triaged and merged into cases; each case holds its indicators, assets, evidence, notes, tasks and timeline until it is closed with a resolution | The case-management system: every level-10+ Wazuh alert lands as an IRIS alert; the analyst triages it, opens a case and closes it with an outcome. Its timestamps give the time to respond and to close | 2.4.29 | soc-tools VM, Docker |
| [Velociraptor](https://docs.velociraptor.app) | An endpoint visibility and digital-forensics (DFIR) tool. A server sends queries written in its query language (VQL), packaged as *artifacts*, to clients on the endpoints, which collect processes, connections, logs and files and send them back as evidence | Collects the evidence for each case from the victim: processes, logins, crontabs, files and raw logs | 0.77.4 | server on soc-tools, client on the victim |

**Supporting tools and services:**

| Tool | What it is | Its job in this lab |
|---|---|---|
| [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon) 15.21 | Microsoft Sysinternals' *System Monitor*: a Windows service that logs process creation, network connections and file and registry changes to the Windows event log | Gives the laptop's Wazuh agent detailed Windows activity (the laptop is monitored, never attacked) |
| [VirusTotal](https://www.virustotal.com) | An online service that checks files (by hash), URLs, domains and IP addresses against dozens of antivirus engines and reputation sources; free API with a daily quota | Reputation of public IPs, file hashes and domains during enrichment; it called the EICAR file malicious (65 of 73 engines) |
| [AbuseIPDB](https://www.abuseipdb.com) | A community database of IP addresses reported for abuse (scanning, brute force, spam), with an *abuse confidence score* per IP; free API | Reputation of public IPs during enrichment |
| [Discord](https://discord.com) | A chat app; a channel on a private server accepts messages through a webhook | The analyst's notification channel: verdicts, *approval needed* (never with a link) and the response results |
| [Kali Linux](https://www.kali.org) 2026.3 | A Linux distribution for penetration testing that ships with attack tools | The attacker VM, used only against the victim |
| [Nmap](https://nmap.org) | A network scanner: finds hosts, open ports, the services behind them and the operating system | Scenario 2's port scan and service discovery |
| [Hydra](https://github.com/vanhauser-thc/thc-hydra) | A password-guessing tool for login services such as SSH | The SSH brute force of scenarios 1 and 5 |
| [EICAR test file](https://www.eicar.org/download-anti-malware-testfile/) | A harmless, standard 68-byte file that every antivirus engine detects as if it were malware | Scenario 3's "malicious" download: real detections, no real malware |
| [VirtualBox](https://www.virtualbox.org) | Oracle's free desktop hypervisor | Runs the five VMs on the Windows 11 laptop, on a host-only network |
| [Docker](https://www.docker.com) and Compose | Containers, and a tool that runs a multi-container application from one YAML file | Runs MISP, DFIR-IRIS and Shuffle on soc-tools, each as its own Compose project, started only when a milestone needs it |
| [Ubuntu Server](https://ubuntu.com/server) 24.04 | A Linux server distribution | The operating system of soc-tools and the victim |
| `wazuh-logtest` | Wazuh's built-in tester: runs a log line through the decoders and rules and shows which rule fires | Tests every rule change before the manager restarts |
| [gitleaks](https://github.com/gitleaks/gitleaks) | A scanner that finds secrets (keys, tokens, passwords) in a git history and in files | The final secret scan before publishing |

## How an alert moves through the lab

**Detect and enrich**

```mermaid
flowchart LR
    KALI["Kali · attacker<br/>.40"]
    LAP["Laptop · .1<br/>agent 001 + Sysmon<br/>monitored, never a target"]
    subgraph VIC["aegis-victim · .30"]
        SUR["Suricata 8 IDS"]
        AG2["Wazuh agent 002"]
    end
    subgraph WZ["Wazuh-SOC · .105"]
        WM["Wazuh manager<br/>rules + MISP IP list"]
        WIX[("indexer + dashboard")]
    end
    subgraph TL["soc-tools · .20"]
        SH["Shuffle SOAR<br/>minisoc-enrich"]
        IR["DFIR-IRIS"]
        MP["MISP"]
    end
    EXT(["VirusTotal<br/>AbuseIPDB"])
    DC(["Discord"])

    KALI -- "1 attack" --> SUR
    SUR -- "eve.json" --> AG2
    AG2 -- "2 logs, IDS alerts" --> WM
    LAP -- "logs" --> WM
    MP -. "daily IP list" .-> WM
    WM --> WIX
    WM -- "3 level 10+ alert" --> IR
    WM -- "3 level 10+ alert" --> SH
    SH -- "4 lookups" --> MP
    SH -- "4 public IOCs" --> EXT
    SH -- "4 verdict" --> IR
    SH -- "4 verdict" --> DC
```

**Investigate, respond, close**

```mermaid
flowchart LR
    ANL["Analyst<br/>browser on the laptop"]
    subgraph TL["soc-tools · .20"]
        IR["DFIR-IRIS<br/>alert → case"]
        VR["Velociraptor server"]
        SH["Shuffle SOAR<br/>waiting for approval"]
    end
    subgraph WZ["Wazuh-SOC · .105"]
        API["Wazuh API"]
        WM["Wazuh manager"]
    end
    subgraph VIC["aegis-victim · .30"]
        VCL["Velociraptor client"]
        AG2["Wazuh agent 002"]
        FWD["firewall-drop<br/>block for 600 s"]
    end

    ANL -- "5 triage, case, 7 close" --> IR
    ANL -- "5 collect evidence" --> VR
    VR <-- "artifacts" --> VCL
    ANL -- "6 approve" --> SH
    SH -- "6 block request<br/>agent 002 only" --> API
    API --> WM
    WM -- "active response" --> AG2
    AG2 --> FWD
```

1. Kali attacks aegis-victim, the only target.
2. Suricata's alerts and the system logs reach Wazuh, whose rules (stock plus the lab's own) raise the alerts.
3. Every alert of level 10 or more (the laptop's excepted) becomes an IRIS alert and starts a Shuffle workflow.
4. Shuffle checks the IPs, hashes and domains against MISP, VirusTotal and AbuseIPDB, comments its verdict on the IRIS alert and posts it to Discord.
5. The analyst triages, opens a case and collects evidence with Velociraptor.
6. After the analyst's approval in Shuffle, Wazuh blocks the attacker on the victim for 10 minutes.
7. The case is closed with a resolution.

More diagrams, including the whole incident as a timed sequence: [docs/diagrams](docs/diagrams/README.md).

## Attack scenarios

| # | Scenario | ATT&CK | First alert | Approved block after the IRIS alert | IRIS outcome | Playbook |
|---|---|---|---|---|---|---|
| 1 | [SSH brute force from Kali](scenarios/1-ssh-bruteforce) | T1110 | 1.6 s | 3 min 13 s | True positive without impact | [ssh-brute-force](playbooks/ssh-brute-force.md) |
| 2 | [Port scan and service discovery](scenarios/2-port-scan) | T1046 | 0.4 s (the scan itself named after 193 s) | 1 min 52 s | True positive without impact | [port-scan](playbooks/port-scan.md) |
| 3 | [EICAR test file downloaded from a MISP-listed host](scenarios/3-eicar-download) (planned scenario 4 merged in) | T1105 | 71 ms | 2 min 15 s | True positive without impact | [malicious-file-download](playbooks/malicious-file-download.md) |
| 5 | [Password guessing that succeeds, then cron persistence with a beacon](scenarios/5-cron-persistence) | T1110, T1078, T1053.003, T1071.001 | 2.4 s (login 0.24 s and crontab 0.047 s after their log lines) | 1 min 32 s | **True positive with impact**: account and job removed | [account-compromise-cron-persistence](playbooks/account-compromise-cron-persistence.md) |

Each scenario's write-up (what was planned, what Wazuh raised and when, the enrichment, the approval, the Velociraptor evidence, the closure, the problems met) is in [docs/m7-scenarios.md](docs/m7-scenarios.md). Two more playbooks cover the shared steps: [contain an attacking IP](playbooks/contain-attacking-ip.md) and [investigate an endpoint with Velociraptor](playbooks/investigate-endpoint-velociraptor.md).

## Results

![Where the time went: detection took seconds, the case took the minutes](metrics/charts/m8-time-breakdown.png)

- **Detection took seconds; the case took the minutes.** Host events that Wazuh reads in real time raised an alert in under a second, Suricata's in 1–4 s. The approved block is the smallest part of every incident; the investigation and the write-up are the real work ([all charts and definitions](docs/m8-metrics.md)).
- **Under 1 in 5 high alerts was an attack.** Half of all 672 alerts at level 10 or more came from one false positive on the tools VM, found with the dashboard's volume panel and fixed at its source, not hidden with a filter.
- **The grey parts are the laptop, not the SOC:** with 16 GB, the attack VMs and the tools VM can't run together, so each scenario's alerts were replayed into IRIS and Shuffle afterwards (13–20 min later; about 2 s when everything runs at once).

## Highlights

- **Detection engineering:** the lab's own Wazuh rules for MISP indicator matches (including a single successful SSH login from a known-bad IP), account and privileged-group changes, sudoers, `authorized_keys`, cron and systemd changes, and files landing in Downloads. Every rule change is tested with `wazuh-logtest` against the new and the regression test sets before the manager restarts ([rules](wazuh/manager/rules), [tests](wazuh/manager/tests)).
- **Noise reduction:** three correlation rules turned about 1,100 per-port alerts of a port scan into 19, with one alert that names the scan (T1046).
- **A response that can't hurt the wrong machine:** one approval per attacker and 10 minutes, the lab's own addresses refused, and four independent locks (the app, Wazuh RBAC, active response off on the other agents, the response block in the config), each tested ([m5-response.md](docs/m5-response.md)).
- **Secrets handling:** the approval step's links carry the run's key, so they never leave Shuffle (Discord says *approval needed*, with no link). Testing found that Shuffle keeps the decrypted credentials of the whole workflow in the record of every run that waits for an approval or ends without one; a session-end routine finds and deletes those records and runs six secret scans ([Shuffle notes](tools-vm/shuffle)).
- **Investigation:** Velociraptor collections answered each case from the endpoint, including custom artifact work where the stock ones fell short ([m6-investigation.md](docs/m6-investigation.md)).
- **Dashboards as code:** the Wazuh dashboard is exported to the repo and imports in one step ([wazuh/dashboard](wazuh/dashboard/README.md)).
- **Written down:** every lab change with its reason and rollback ([changelog](docs/changelog.md)), and write-ups of the lab's own outages ([incidents](docs/incidents)).

## Screenshots

| | |
|---|---|
| [![Wazuh alerts for scenario 5](docs/screenshots/m7-5-1-wazuh-cron-persistence-alerts.png)](docs/screenshots/m7-5-1-wazuh-cron-persistence-alerts.png) **Wazuh:** scenario 5's alerts, from the brute force to the planted cron job and its removal | [![IRIS alert with Shuffle's enrichment](docs/screenshots/m7-3-2-iris-eicar-alert-virustotal.png)](docs/screenshots/m7-3-2-iris-eicar-alert-virustotal.png) **DFIR-IRIS:** the EICAR alert with Shuffle's verdict (VirusTotal 65/73) as a comment |
| [![Discord approval and response](docs/screenshots/m7-1-6-discord-approval-and-response.png)](docs/screenshots/m7-1-6-discord-approval-and-response.png) **Shuffle via Discord:** *approval needed* (no link, by design), then the approved block | [![Velociraptor crontab collection](docs/screenshots/m7-5-2-velociraptor-crontab-deploy.png)](docs/screenshots/m7-5-2-velociraptor-crontab-deploy.png) **Velociraptor:** the planted crontab and its beacon, collected from the victim |

## Milestones

| Milestone | Result |
|---|---|
| 0 Plan | [00-plan.md](docs/00-plan.md): architecture, where each tool runs, RAM budget per milestone |
| 1 Network visibility | [m1-network-visibility.md](docs/m1-network-visibility.md): Suricata's alerts in Wazuh, proved with an Nmap scan from Kali |
| 2 Threat intelligence | [m2-threat-intel.md](docs/m2-threat-intel.md): MISP indicators matched in Wazuh; a connection to a test indicator detected in about 2 s |
| 3 Case management | [m3-case-management.md](docs/m3-case-management.md): alerts of level 10 and up become IRIS alerts by themselves (about 7 s end to end) |
| 4 Automation | [m4-automation.md](docs/m4-automation.md): Shuffle enriches each alert, comments on IRIS and notifies Discord; missed alerts are replayed once each |
| 5 Response | [m5-response.md](docs/m5-response.md): blocks after the analyst's approval only, with four locks |
| 6 Investigation | [m6-investigation.md](docs/m6-investigation.md): Velociraptor answered a case from the endpoint, then found and removed leftover privileged accounts |
| 7 Scenarios | [m7-scenarios.md](docs/m7-scenarios.md): detection gaps closed first, then the four scenarios end to end |
| 8 Metrics | [m8-metrics.md](docs/m8-metrics.md): time to detect, respond and close per scenario; the SOC view dashboard |
| 9 Publish | This page, the [diagrams](docs/diagrams/README.md), the tool descriptions, the MIT license and a final secret scan with gitleaks |

## Repository layout

| Folder | What's in it |
|---|---|
| [docs/](docs) | Plan, one write-up per milestone, status, change log, diagrams, incident write-ups, screenshots |
| [playbooks/](playbooks) | One playbook per scenario, plus containment and endpoint investigation |
| [scenarios/](scenarios) | The attack and clean-up scripts of each scenario, with their guards |
| [wazuh/](wazuh) | Manager rules, rule tests, integration scripts (IRIS, Shuffle, replay), config excerpts, the dashboard export |
| [tools-vm/](tools-vm) | soc-tools: Docker Compose overrides and notes for MISP, DFIR-IRIS and Shuffle (including the lab's own Shuffle apps), the Velociraptor server |
| [lab-vms/](lab-vms) | Setup notes for the victim, Kali, the tools VM and the laptop |
| [suricata/](suricata) | Suricata's setup on the victim |
| [metrics/](metrics) | The scenarios' numbers, definitions and charts |

No secrets are in the repo: real values live in a gitignored `secrets.env` ([template](secrets.example.env)), and the whole history is scanned before every push.

## Known limitations and future work

- **RAM:** the 16 GB laptop can't run all five VMs, so each scenario ran in two phases and the alerts reached IRIS and Shuffle by replay, 13–20 minutes late. MISP was kept off after milestone 4; its indicators stayed in Wazuh through the daily export.
- **Virtualisation:** with Windows Memory Integrity on, VirtualBox runs every VM through Hyper-V, and the second vCPU of the 2-vCPU VMs stalled for minutes at a time (a block lifted after 1,331 s instead of 600 s, a collection waited almost 15 min). Not fixed; candidate fixes are one vCPU per small VM, Memory Integrity off (a security trade-off on the host) or another hypervisor.
- **Sensor placement:** Suricata runs on the victim itself, not on a separate sensor; it misses traffic that never reaches the victim, and root on the victim could tamper with it.
- **Containment gap:** `firewall-drop` blocks inbound and forwarded traffic only, so a beacon going out from the victim continues while the attacker is blocked.
- **ATT&CK coverage:** the threat-intel rules carry no technique tag (a MISP match says *who*, not *what*); the beacon rule is the candidate for T1071.
- **Accepted risks:** Wazuh RBAC can't limit *which* active-response command the responder account starts on the victim; DFIR-IRIS 2.4.29 has open stored-XSS advisories (mitigated by sending it only validated values) and no login rate limiting. Both stay inside the host-only lab.
- **Still on the backlog:** tuning the laptop's Sysmon noise (the laptop stays out of the IRIS scope until then), rate limits in the integrations against alert storms, and host hardening (SSH keys, the Wazuh API limited to the hosts that use it). The full list is under *Open items* in [docs/status.md](docs/status.md).

## License

[MIT](LICENSE): reuse the configs, rules, scripts and docs freely, keeping the copyright notice. The tools themselves (Wazuh, Suricata, MISP, Shuffle, DFIR-IRIS, Velociraptor) keep their own licenses; this repo holds only what was written for the lab around them.
