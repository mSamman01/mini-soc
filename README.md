# Mini SOC

An end-to-end, open-source SOC lab. One alert goes through the whole process a real SOC follows: **detect → enrich → open a case → investigate → respond → close**.

**Stack:** Wazuh (SIEM) · Suricata (network IDS) · MISP (threat intel) · Shuffle (SOAR) · DFIR-IRIS (case management) · Velociraptor (endpoint forensics). Everything runs in VirtualBox on a 16 GB laptop.

**Status:** milestones 0 (plan), 1 (Suricata → Wazuh network visibility), 2 (MISP threat intelligence → Wazuh), 3 (case management in DFIR-IRIS) and 4 (automation with Shuffle) are done. Current state: [docs/status.md](docs/status.md). Plan: [docs/00-plan.md](docs/00-plan.md). Every change made to the lab: [docs/changelog.md](docs/changelog.md).

| Milestone | Results |
|---|---|
| 1 Network visibility | [docs/m1-network-visibility.md](docs/m1-network-visibility.md): an Nmap scan from Kali detected by Suricata and shown in Wazuh |
| 2 Threat intelligence | [docs/m2-threat-intel.md](docs/m2-threat-intel.md): MISP indicators matched in Wazuh, detection of a real connection to a test indicator in about 2 s, alert levels tuned (4 → 2 actionable alerts per connection) |
| 3 Case management | [docs/m3-case-management.md](docs/m3-case-management.md): lab alerts of level 10 and up become DFIR-IRIS alerts by themselves (about 7 s from the first SSH brute-force attempt to the IRIS queue), then are triaged, closed with a resolution or escalated into a case |
| 4 Automation | [docs/m4-automation.md](docs/m4-automation.md): a Shuffle workflow enriches each alert with VirusTotal, AbuseIPDB and MISP, comments its verdict on the IRIS alert and notifies Discord (about 26 s from the first attack attempt); alerts missed while the SOAR is down are replayed afterwards, once each |

Incident write-ups: [docs/incidents](docs/incidents).
