# Mini SOC

An end-to-end, open-source SOC lab. One alert goes through the whole process a real SOC follows: **detect → enrich → open a case → investigate → respond → close**.

**Stack:** Wazuh (SIEM) · Suricata (network IDS) · MISP (threat intel) · Shuffle (SOAR) · DFIR-IRIS (case management) · Velociraptor (endpoint forensics). Everything runs in VirtualBox on a 16 GB laptop.

**Status:** milestones 0 (plan), 1 (Suricata → Wazuh network visibility) and 2 (MISP threat intelligence → Wazuh) are done. Current state: [docs/status.md](docs/status.md). Plan: [docs/00-plan.md](docs/00-plan.md). Every change made to the lab: [docs/changelog.md](docs/changelog.md).

| Milestone | Results |
|---|---|
| 1 Network visibility | [docs/m1-network-visibility.md](docs/m1-network-visibility.md): an Nmap scan from Kali detected by Suricata and shown in Wazuh |
| 2 Threat intelligence | [docs/m2-threat-intel.md](docs/m2-threat-intel.md): MISP indicators matched in Wazuh, detection of a real connection to a test indicator in about 2 s, alert levels tuned (4 → 2 actionable alerts per connection) |

Incident write-ups: [docs/incidents](docs/incidents).
