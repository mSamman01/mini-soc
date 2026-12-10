# Mini SOC

An end-to-end, open-source SOC lab. One alert goes through the whole process a real SOC follows: **detect → enrich → open a case → investigate → respond → close**.

**Stack:** Wazuh (SIEM) · Suricata (network IDS) · MISP (threat intel) · Shuffle (SOAR) · DFIR-IRIS (case management) · Velociraptor (endpoint forensics). Everything runs in VirtualBox on a 16 GB laptop.

**Status:** milestones 0 (plan), 1 (Suricata → Wazuh network visibility), 2 (MISP threat intelligence → Wazuh), 3 (case management in DFIR-IRIS), 4 (automation with Shuffle), 5 (response, approved by the analyst) and 6 (investigation with Velociraptor) are done; milestone 7 (end-to-end scenarios) is in progress. Current state: [docs/status.md](docs/status.md). Plan: [docs/00-plan.md](docs/00-plan.md). Every change made to the lab: [docs/changelog.md](docs/changelog.md).

| Milestone | Results |
|---|---|
| 1 Network visibility | [docs/m1-network-visibility.md](docs/m1-network-visibility.md): an Nmap scan from Kali detected by Suricata and shown in Wazuh |
| 2 Threat intelligence | [docs/m2-threat-intel.md](docs/m2-threat-intel.md): MISP indicators matched in Wazuh, detection of a real connection to a test indicator in about 2 s, alert levels tuned (4 → 2 actionable alerts per connection) |
| 3 Case management | [docs/m3-case-management.md](docs/m3-case-management.md): lab alerts of level 10 and up become DFIR-IRIS alerts by themselves (about 7 s from the first SSH brute-force attempt to the IRIS queue), then are triaged, closed with a resolution or escalated into a case |
| 4 Automation | [docs/m4-automation.md](docs/m4-automation.md): a Shuffle workflow enriches each alert with VirusTotal, AbuseIPDB and MISP, comments its verdict on the IRIS alert and notifies Discord (about 26 s from the first attack attempt); alerts missed while the SOAR is down are replayed afterwards, once each |
| 5 Response | [docs/m5-response.md](docs/m5-response.md): the workflow offers the analyst one block of the attacker per 10 minutes (12 alerts → 1 question); after approval in Shuffle, Wazuh blocks the IP on the victim within seconds and lifts the block after 10 minutes. Four independent locks keep responses away from the laptop. Playbook: [playbooks/contain-attacking-ip.md](playbooks/contain-attacking-ip.md) |
| 6 Investigation | [docs/m6-investigation.md](docs/m6-investigation.md): Velociraptor answered IRIS case #2 from the endpoint (the request came from `curl` in an authorised test, found in the shell history 39 minutes into the session), then a persistence sweep found two privileged accounts and a root-run SSH gateway left over from an earlier project. Their history was rebuilt from the endpoint and the SIEM, they were removed and the case was closed as not compromised. Custom artifact for account state without collecting password hashes. Playbook: [playbooks/investigate-endpoint-velociraptor.md](playbooks/investigate-endpoint-velociraptor.md) |
| 7 Scenarios (in progress) | [docs/m7-scenarios.md](docs/m7-scenarios.md): step 0 closed the detection gaps found in milestone 6: account creation and deletion, privileged-group changes (`usermod -aG sudo` had been invisible) and changes to sudoers, `authorized_keys`, cron and systemd units now raise IRIS-level alerts within 2 s; a live test caught a rule that only covered `sudo` and a regression test now guards it. **Scenario 1 (SSH brute force):** detected in about 2 s, one approved block for 33 alerts, the host confirmed untouched with Velociraptor, case closed; a rootcheck alert storm on the tools VM was contained, fixed at the source (scan 23 min → 50 s) and purged without losing the real incident's runs ([playbook](playbooks/ssh-brute-force.md)) |

Incident write-ups: [docs/incidents](docs/incidents).
