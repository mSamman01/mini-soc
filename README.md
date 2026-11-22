# Mini SOC

An end-to-end, open-source SOC lab. One alert goes through the whole process a real SOC follows: **detect → enrich → open a case → investigate → respond → close**.

**Stack:** Wazuh (SIEM) · Suricata (network IDS) · MISP (threat intel) · Shuffle (SOAR) · DFIR-IRIS (case management) · Velociraptor (endpoint forensics). Everything runs in VirtualBox on a 16 GB laptop.

**Status:** Milestone 0, planning. The architecture, RAM budget, network layout and tool versions are in [docs/00-plan.md](docs/00-plan.md). Every change made to the lab is recorded in [docs/changelog.md](docs/changelog.md).
