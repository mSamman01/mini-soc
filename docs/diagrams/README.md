# Diagrams (as built)

How the lab actually ended up, after milestones 1–8. The diagram in the [milestone 0 plan](../00-plan.md#2-architecture) is the plan; where the two differ, this page is right. GitHub draws these diagrams from the Mermaid text, so they live in Git like the configs.

Everything sits on the host-only network 192.168.56.0/24; nothing in the lab is reachable from the internet. The boxes are the VMs: Wazuh-SOC (.105) is the SIEM, soc-tools (.20) runs Shuffle, DFIR-IRIS and MISP in Docker plus the Velociraptor server, aegis-victim (.30) is the only target, Kali (.40) the attacker, and the laptop (.1) both hosts the lab and is a monitored endpoint that is never attacked or blocked.

## 1. Detect and enrich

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

1. **Attack:** Kali attacks aegis-victim.
2. **Detection:** Suricata watches the victim's network interface; the victim's Wazuh agent sends Suricata's `eve.json` and the system logs to the manager. Wazuh's rules raise the alerts: the stock rules plus the lab's own (MISP indicator matches, account and persistence changes, downloads). MISP's IP indicators reach Wazuh as a daily exported list, so a match costs no lookup at alert time.
3. **Alert routing:** two integration scripts on the manager send every alert of level 10 or more to DFIR-IRIS, as an IRIS alert, and to Shuffle, by webhook with a shared header key. The laptop's alerts are not sent.
4. **Enrichment:** Shuffle's workflow `minisoc-enrich` pulls out the IPs, hashes and domains, checks them against MISP, VirusTotal and AbuseIPDB (lab addresses go to MISP only), comments its verdict on the IRIS alert and posts it to Discord.

## 2. Investigate, respond, close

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

5. **Investigation:** the analyst triages the IRIS alert, merges it into a case, and collects evidence from the victim with Velociraptor (processes, logins, crontabs, files, raw logs).
6. **Response:** when an attacker IP is involved, the workflow posts *approval needed* to Discord (no link) and waits. Only after the analyst approves inside Shuffle does it call the Wazuh API, which tells agent 002 to block the IP with `firewall-drop` for 600 s.
7. **Close:** the analyst closes the case in IRIS with a resolution; the timestamps give the [metrics](../../metrics/README.md).

**Not drawn:** the NAT links (internet access for the tools' outbound lookups only), the lab's time source (chrony on Wazuh-SOC), and `minisoc-replay.py` on the manager, which sends stored alerts to IRIS and Shuffle after soc-tools was off. That last one is the lab's RAM workaround: the laptop can't run the attack VMs and soc-tools at the same time (see [m7-scenarios.md](../m7-scenarios.md)). MISP itself was kept off after milestone 4 to save RAM: the exported list kept its indicators in Wazuh, and Shuffle's MISP lookup just timed out.

## 3. One incident, with the measured times

```mermaid
sequenceDiagram
    autonumber
    participant K as Kali
    participant V as aegis-victim<br/>(Suricata, agent 002)
    participant W as Wazuh
    participant I as DFIR-IRIS
    participant S as Shuffle
    participant E as MISP, VirusTotal,<br/>AbuseIPDB
    participant A as Analyst
    participant R as Velociraptor
    K->>V: attack
    V->>W: logs and IDS alerts
    Note over W: alert 0.05–3.6 s after the event<br/>(flow-based scan rule: 193 s)
    W->>I: IRIS alert (level 10+)
    W->>S: webhook (level 10+)
    S->>E: lookups
    S->>I: verdict as a comment
    S-->>A: Discord: verdict, approval needed (no link)
    A->>S: approve inside Shuffle
    Note over A,S: 1.5–3.2 min after the IRIS alert
    S->>W: block request (Wazuh API, agent 002 only)
    W->>V: firewall-drop for 600 s
    Note over V: block in place 0.4–2.7 s after the approval
    A->>R: start a collection
    R->>V: collection request
    V-->>R: processes, logins, crontabs, files
    A->>I: case closed with a resolution
    Note over A,I: 28–73 min after the IRIS alert
```

Times from the four scenarios of milestone 7 ([metrics](../../metrics/README.md)). In the lab, step 3 came 13–20 minutes after step 2, because the alerts were replayed once soc-tools could run; with enough RAM it takes about 2 s.

## 4. Why a block can't reach the laptop

```mermaid
flowchart LR
    REQ["Block request<br/>from Shuffle"] --> L1["1 · Wazuh Lab app<br/>agent 002 and the block<br/>command fixed in code"]
    L1 --> L2["2 · Wazuh RBAC<br/>shuffle-responder:<br/>agent 002 only"]
    L2 --> L3["3 · active response<br/>off on the laptop (001)<br/>and soc-tools (003)"]
    L3 --> L4["4 · ossec.conf<br/>response block:<br/>agent 002 only"]
    L4 --> BLK["firewall-drop<br/>on aegis-victim<br/>600 s, then lifted"]
    L2 -. "001, 003: 403" .-> NO["refused"]
    L3 -. "error 1750" .-> NO
```

Four independent locks, each tested in milestone 5. Before any of them, the workflow refuses to offer a block for the lab's own addresses (.1, .20, .30, .105) or non-lab private addresses, and offers at most one block per attacker IP and 10 minutes. Accepted risk: RBAC can't limit *which* active-response command the responder account starts on agent 002, a throwaway VM. Details: [m5-response.md](../m5-response.md) and the playbook [contain-attacking-ip.md](../../playbooks/contain-attacking-ip.md).
