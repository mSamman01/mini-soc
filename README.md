# Mini SOC

An end-to-end, open-source SOC lab. One alert goes through the whole process a real SOC follows: **detect → enrich → open a case → investigate → respond → close**.

**Stack:** Wazuh (SIEM) · Suricata (network IDS) · MISP (threat intel) · Shuffle (SOAR) · DFIR-IRIS (case management) · Velociraptor (endpoint forensics). Everything runs in VirtualBox on a 16 GB laptop.

**Status:** milestones 0 (plan) and 1 (Suricata → Wazuh network visibility) are done. Current state: [docs/status.md](docs/status.md). Plan: [docs/00-plan.md](docs/00-plan.md). Every change made to the lab: [docs/changelog.md](docs/changelog.md). Milestone 1 results: [docs/m1-network-visibility.md](docs/m1-network-visibility.md).
