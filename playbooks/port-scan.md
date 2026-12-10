# Playbook: port scan against a lab host

_Mini SOC, milestone 7 scenario 2. Tools: Wazuh (with Suricata and the MISP indicator list), DFIR-IRIS, Shuffle (`minisoc-enrich`), Velociraptor. Tested 2026-12-10: [docs/m7-scenarios.md](../docs/m7-scenarios.md#scenario-2-port-scan-and-service-discovery-from-kali)._

## When this playbook starts

Alerts of level 10 or more from one source against one lab host:

| Rule | Level | What it means |
|---|---|---|
| 100207 | 12 | **20 or more probes (Suricata flows with no application data) from a MISP-listed source within 2 minutes:** a port or host scan. Arrives a few minutes after the scan, when Suricata times the flows out |
| 100202 | 12 | Suricata signature from a MISP-listed IP: `ET SCAN NMAP OS Detection Probe`, `ET SCAN Suspicious inbound to <database> port`, `ET SCAN Potential SSH/VNC Scan`. Arrives within seconds |
| 100205 | 10 | Unidentified protocol from a MISP-listed IP; during a scan, Nmap's OS-detection UDP probe |
| 100200 | 10 | A protocol record (`ssh`, `http` …) from a MISP-listed IP: the service-version probe of an open port |

The per-port records (100206, level 5) and Suricata's decoder events (100208, level 6) stay in Wazuh as context; they never reach IRIS or Shuffle.

**A scan is reconnaissance, not a compromise.** The playbook's real question is what comes next. **If the same source also raises SSH (5710–5763), web or any other attack alerts, or a login (5715, 40112), switch to that playbook** ([ssh-brute-force.md](ssh-brute-force.md)) and keep the scan in the same case.

## 1. Triage (IRIS, about 3 minutes)

1. **Alerts → filter Status: New.** Group the burst: same source, same target, a few minutes. One scan produced 19 alerts on 2026-12-10.
2. Open the **100207** alert first (its title says "probed many ports or hosts") and read Shuffle's enrichment comment: assessment, `complete`, and what MISP, VirusTotal and AbuseIPDB said.
3. Answer three questions:
   - Is the source one of the lab's own machines (.1 laptop, .20 soc-tools, .105 Wazuh)? Then it's an admin's scan or a monitoring check, not an attack.
   - **What did the scanner touch?** Look at the signatures and destination ports in the 100202 alerts: database ports, SSH and VNC are the usual first targets.
   - **Did the scan reach a service?** A 100200 record (a protocol, such as `ssh`) means a service answered; the next step for an attacker is that service.

## 2. Contain (Shuffle, about 1 minute): optional for a scan

A block for a scan alone is a judgement call: it costs little (10 minutes, self-healing) and stops a follow-up attack from the same address, but a real attacker can switch IPs. In the lab, **approve the first offer** with a note (for example "MISP-listed IP scanning aegis-victim (T1046); temporary block approved") and follow [contain-attacking-ip.md](contain-attacking-ip.md), sections 2 and 3: check rule 651 (blocked) and, 600 s later, 652 (lifted).

**Expect a second offer for the same IP.** The scan summary arrives minutes after the signatures, in a new 10-minute slice, so Shuffle asks again. If the first block is still active, answer **Stop** with the note "duplicate offer, block already active".

## 3. Scope (Wazuh, about 2 minutes)

Wait until the flow records have arrived (about 3–5 minutes after the scan), then on Wazuh-SOC, with the read-only hunt script (routine in `docs/status.md`):

```bash
sudo /var/ossec/framework/python/bin/python3 alert-archive-grep.py '^\{"timestamp":"<day>T<hour>:.*<source IP, dots escaped>' --since <day>
```

Note the first alert, the totals by rule (how many probes, 100206, give the scan's size), the level-10+ count (it should match the number of IRIS alerts) and **anything from the source after the scan that isn't part of it**. A bare `'192\.168\.56\.40'` also finds older scenarios with the same attacker IP; anchor the search on the time.

Then compare with the sensor: on the victim, `sudo grep -h '<day>T<hour>' /var/log/suricata/eve.json | grep <source IP> | grep -o 'event_type.:.[a-z_]*' | sort | uniq -c`. Flow records still being written show up as a smaller count; a large, lasting difference means lost events.

## 4. Investigate the host (Velociraptor, about 5 minutes)

**Questions:** *what did the scanner learn, and did anything follow?*

1. New collection on the host's client: **`Linux.Network.NetstatEnriched`** (listening sockets with their process: the host's attack surface; and current connections) and **`Linux.Sys.LastUserLogin`** (every interactive login in `wtmp`, with its source). Don't log in to the host first.
2. **Attack surface:** list the sockets in `LISTEN` on an address other than 127.x. They should match the open ports in the scan. **A port listening that the scanner didn't report, or a process you can't explain, is a finding of its own.** On Ubuntu 24.04, port 22 belongs to systemd (PID 1), not sshd: SSH uses socket activation.
3. **Follow-up:** in the collection's **Notebook**:

```sql
SELECT login_IpAddr, login_User, count() AS Logins,
       min(item=str(str=login_time)) AS FirstLogin,
       max(item=str(str=login_time)) AS LastLogin
FROM source(artifact="Linux.Sys.LastUserLogin")
GROUP BY login_IpAddr, login_User
```

   No login and no socket from the source: the scan was all there was. A login from the source: it's a compromise; follow [investigate-endpoint-velociraptor.md](investigate-endpoint-velociraptor.md).

## 5. Case and closure (IRIS, about 10 minutes)

1. **Merge the burst into one case**: the 100207 alert into a new case, then the others into that **existing** case (IRIS 2.4.29 fails when several alerts are merged into a *new* case without a template).
2. Classification **Information-Gathering: Scanning**; asset compromise status; severity **Low** for a scan with no follow-up (Medium or higher if a follow-up attack is in the same case).
3. A closing note: summary, both questions with the evidence, timeline, metrics, verdict, side findings.
4. Status **True positive without impact**, then **Close case**.

## Why it's built this way

- **One alert per scan, not one per port.** The per-port records stay searchable at level 5; only the correlation (100207) and the real signatures reach the analyst. Before these rules, the same scan meant about 1,122 IRIS alerts and Shuffle runs.
- **Two detection times, on purpose.** Signatures flag the probes within seconds; the "this is a scan" verdict waits for Suricata's flow records. The analyst sees the first signal at once and the summary a few minutes later.
- **Only the inbound side is lowered.** A lab host connecting *to* a MISP-listed IP, even without data, stays at level 10: that's a possible command-and-control channel, not a scan.
- **The scan's result is checked on the host.** Nmap's view and the host's own socket list must agree; a disagreement is the interesting part.

## Lessons from the test run

- **Wait for the flow records.** A hunt two minutes after the scan found the signatures but none of the 1,064 probe records: they arrived about 3 minutes after the scan, all at once.
- **Verify the response on the endpoint.** The block was applied at 22:14:52 but lifted after 734 s instead of 600 s; only the victim's own log showed it. The cause is still open.

## Measured on 2026-12-10 (scenario 2)

| Metric | Value |
|---|---|
| Time to detect (first Wazuh alert at level 10+) | about 1 s |
| Time to recognise the scan (100207) | 3 min 14 s |
| Time to respond (first replayed alert to approved block) | 1 min 52 s |
| Phase gap (attack end to replay, a RAM constraint of the lab) | about 16 min |
| Time to close (first IRIS alert to closed case) | about 28 min |
| Alerts → level 10+ → cases | 1,123 → 19 → 1 |
