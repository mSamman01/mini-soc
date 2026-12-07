# Milestone 4: Automation (Wazuh → Shuffle → enrichment → IRIS and Discord)

_Status: done on 2026-12-06 (UTC; the night of 2026-12-06 to 12-07 in Riyadh). Shuffle was installed on 2026-12-01/02, hardened and given lab apps on 2026-12-03, the workflow was built on 2026-12-04/05, the Wazuh integration went live on 2026-12-06 at 17:39 UTC, and the attack-then-replay test passed at 23:26 UTC the same day._

**Goal:** an alert that matters is enriched by itself. Wazuh hands it to a SOAR workflow that looks up its IPs, file hashes and domains in VirusTotal, AbuseIPDB and MISP, writes a verdict into the alert's IRIS record, and notifies the analyst. And if the SOAR or case tool is down, no alert is lost.

## What was built

| Part | Where | Details |
|---|---|---|
| Shuffle v2.3.0 (self-hosted) | soc-tools (192.168.56.20), Docker | Official repo at tag `v2.3.0`, every image pinned. HTTPS on `192.168.56.20:3443` only, with the lab's own certificate, plain Docker mode, pipelines and the hourly health check off, `CLEANUP=true`. Setup, hardening and 7 findings: [tools-vm/shuffle](../tools-vm/shuffle/README.md) |
| Lab apps | Shuffle | **Enrich Lab** (parses the alert, writes the verdict; no network, no secrets), **IRIS Lab** and **Discord Lab** (custom, TLS pinned, secrets only in Shuffle's encrypted *App auth*), **AbuseIPDB Lab** (generated from [an OpenAPI file](../tools-vm/shuffle/apps/abuseipdb-lab.openapi.json), key in a header). Catalog apps *Virustotal v3* and *MISP* |
| Workflow `minisoc-enrich` | Shuffle | Webhook trigger with a secret header → `parse` → lookups → `summary` → IRIS comment → Discord. Described below |
| Integration script | Wazuh-SOC | [`custom-shuffle.py`](../wazuh/manager/integrations/custom-shuffle.py): same scope as IRIS, certificate pinned, secret header, returns at once and posts from a background copy, one retry, one log line per alert |
| Replay script | Wazuh-SOC | [`minisoc-replay.py`](../wazuh/manager/integrations/minisoc-replay.py): after an outage, sends the stored alerts that never reached IRIS or Shuffle. Dry run by default |
| `ossec.conf` | Wazuh-SOC | One more `<integration>` block ([excerpt](../wazuh/manager/ossec.conf-shuffle-integration.excerpt.txt)) |
| Secret scan | soc-tools | [`minisoc-secret-scan`](../tools-vm/shuffle/minisoc-secret-scan.sh): finds every place Shuffle stores a given secret in plain text, without ever printing it |
| Test alerts | Repo | [shuffle-workflows/test-alerts](../shuffle-workflows/test-alerts/README.md): seven Wazuh-shaped alerts (lab IP, public IP, EICAR hash, domain, nothing to enrich, hostile text, a real IRIS alert) with the expected results |

## How it fits together

```
 Wazuh alert, level ≥ 10 ──▶ wazuh-integratord (runs the integrations one after the other)
        │                                   │
        │ custom-iris.py (milestone 3)      │ custom-shuffle.py
        ▼                                   │  1. in scope? (same rule as IRIS)
  IRIS alert in the queue                   │  2. returns at once; a background copy waits 10 s,
        ▲                                   │     so the IRIS alert exists first
        │                                   ▼
        │              HTTPS POST to Shuffle's webhook (certificate pinned, X-Minisoc-Key header)
        │                                   ▼
        │        minisoc-enrich:  parse (Enrich Lab: validated IOCs and yes/no flags)
        │                           ├─ public IP ─▶ VirusTotal IP + AbuseIPDB
        │                           ├─ file hash ─▶ VirusTotal file
        │                           ├─ domain ────▶ VirusTotal domain
        │                           ├─ lab IPs and IOCs ─▶ MISP (live search)
        │                           ▼
        │                        summary (Enrich Lab: assessment high / medium / low / none, complete yes/no)
        │                           ├─▶ iris_find (exact Wazuh id) ─▶ iris_comment ───────────┐
        └───── comment ─────────────┘                                                          ▼
                                                                         Discord message to the analyst
```

**Outage path:** when soc-tools is off, both hand-offs fail and say so in `integrations.log` (`IRIS not reachable`, `NOT sent to Shuffle … replay it later`). Wazuh keeps the alert. Afterwards `minisoc-replay.py` finds the alerts in a time window that IRIS doesn't have (exact match on the Wazuh id) or that Shuffle never got (the log), and sends them once, marked with a `minisoc_replay` field.

## The workflow `minisoc-enrich`

- **`parse`** (Enrich Lab) reads the alert as JSON. It takes indicators only from known fields and validates them (`ipaddress`, hash lengths, a strict domain pattern), skips empty-file hashes and internal suffixes, never treats the reporting machine's own IP as an indicator, and sends private (lab) IPs to MISP only. It returns flat `yes`/`no` flags that the arrows' conditions test. Parsing happens in an app, not in Shuffle Tools' *Execute Python*, because that one pastes the alert into Python source code: attacker-chosen text (an SSH username, a user agent) would end up inside code that runs.
- **Lookups**, each behind its condition: VirusTotal IP, AbuseIPDB (public IPs), VirusTotal file (hashes), VirusTotal domain (domains), MISP restSearch (lab IPs and every IOC). VirusTotal, AbuseIPDB and Discord verify TLS; MISP's key is read-only, expires, and only works from Docker containers on soc-tools (*Allowed IPs* `172.18.0.1`), not from the lab network.
- **`summary`** (Enrich Lab) reads named fields only and gives one assessment: **high / medium / low / none**. VirusTotal: 5+ engines is a strong signal, 2–4 weak, a single detection counts only with a negative reputation, any detection of a file is at least weak. AbuseIPDB: 75+ strong, 25–74 weak. A MISP match is strong. `complete: no` whenever a lookup that was due gave no answer (MISP down, a rate limit), so a "none" from a half-finished run never looks like a clean result.
- **`iris_find` → `iris_comment`** add the verdict to the IRIS alert with the same Wazuh id (exact match: IRIS's own filter is a substring search). **`notify`** sends the Discord message in every case, even when there's no IRIS alert. Text from the alert is escaped, and `[`/`]` become `(`/`)`, so no Markdown link can hide its target.
- **Two Shuffle behaviours this design relies on** (tested with placeholders, 2026-12-05): a node with several parents runs when at least one parent ran and waits for all of them; a node whose parents were all skipped is skipped too. So `summary` has a direct arrow from `parse` and always runs. And Shuffle's run status says SUCCESS even when an app answered with an error, so the workflow checks the apps' own fields (`status`), never Shuffle's `success`.

## Which alerts go to Shuffle

The same scope as IRIS: alerts of **level 10 and up** from the lab machines (agents 000 Wazuh-SOC, 002 aegis-victim, 003 soc-tools), plus **every MISP match** whatever its level. The laptop (agent 001) is left out until its Sysmon noise is tuned (milestone 3, still open).

## Security decisions

- **Only Wazuh can start the workflow.** An open webhook means anyone on the lab network could inject fake alerts into the SOC. The webhook requires a secret header (`X-Minisoc-Key`, 48 random hex characters). Tested: no header and a wrong value both get `401 Bad authentication headers`; the right value starts a run. The webhook URL and the header live only in `/etc/minisoc/shuffle-webhook.json` on Wazuh-SOC (root:wazuh 640), never in `ossec.conf`, the repo or a screenshot.
- **Our own script, not Wazuh's built-in `shuffle.py`.** The built-in one checks TLS against the public CA list only (Shuffle's lab certificate would fail), sends no authentication header, and has no scope filter. `custom-shuffle.py` pins Shuffle's certificate, accepts only the lab webhook URL pattern, and never logs the URL, the header or attacker-chosen text.
- **It never holds up Wazuh.** `wazuh-integratord` waits for each integration in turn, so a slow Shuffle would delay every IRIS alert behind it. The script returns at once and posts from a background copy (`fork` + `setsid`). The 10-second wait before posting lets the IRIS alert exist before `iris_find` looks for it; replays skip the wait.
- **Secrets stay in Shuffle's encrypted *App auth*.** Never in a workflow parameter, where Shuffle stores them in plain text (finding 5). Catalog apps that put a secret in the URL (AbuseIPDB v2, Discord) were replaced by lab apps.
- **Secrets are swept before every snapshot.** Each run leaves decrypted keys in old versions of its run record until OpenSearch merges them. So before every soc-tools snapshot: purge the three Shuffle indices, then `minisoc-secret-scan` for all five secrets, and snapshot only when each says *found in 0 places*. Done again at the end of this milestone.
- **The replay can't flood or duplicate.** Dry run by default; at most 25 alerts and a 7-day window per run; it stops if IRIS can't be asked; and it skips alerts IRIS already has or Shuffle already got.

## Tests

### 1. The workflow with synthetic alerts (2026-12-04 to 12-06)

The seven test alerts were run through the workflow, first by hand and then through the webhook, and every result matched the expected one: VirusTotal on the EICAR hash (65 engines, assessment **high**), 8.8.8.8 (AbuseIPDB whitelisted, score 0), example.com, nothing to enrich (still an IRIS comment and a Discord message), hostile text (decoys in `full_log` ignored, `$exec.agent.name` kept as text), and the MISP lab indicator (live check: 1 match, 192.168.56.40, event 438, assessment **high**).

**MISP down** (2026-12-06, MISP's web server stopped on purpose): the MISP node failed with a connection error, the run still finished, `summary` still ran, and after the fix of 12-06 it says `complete: no` and *live check: no answer* instead of a clean-looking result.

### 2. Live, end to end (2026-12-06 17:43 UTC)

10 SSH attempts as a made-up user from the laptop against soc-tools, no password sent:

| Time (UTC) | What happened |
|---|---|
| 17:43:56 | First attempt |
| 17:43:57.8 | Wazuh rule 5712, level 10 (**about 2 s to detect**) |
| 17:43:58 | IRIS alert 4 |
| 17:44:09 | Posted to Shuffle (the planned 10 s wait) |
| 17:44:22.6 | Shuffle's comment on IRIS alert 4, and the Discord message (**about 26 s end to end**) |

### 3. Attack while soc-tools is down, then replay (2026-12-06 23:10–23:26 UTC)

The situation the replay exists for: attack tests run with soc-tools off to save RAM. soc-tools was off; the target was confirmed at layer 2 first (`192.168.56.30` = `08-00-27-63-54-BF` on the VirtualBox host-only adapter, and the attack block refused to run otherwise); aegis-victim's internet adapter was unplugged.

| Time (UTC) | What happened |
|---|---|
| 23:10:19–21 | 10 SSH attempts as `replay-test-nouser` from the laptop against aegis-victim, all refused |
| 23:10:21 | Wazuh rule 5712, level 10 (about 2 s) |
| 23:10:25 | `custom-iris: … IRIS not reachable (ConnectionError)` |
| 23:11:12 | `custom-shuffle: … NOT sent to Shuffle (ConnectionError); replay it later` |
| 23:14:08 | Wazuh rule 40112, level 12, *Multiple authentication failures followed by a success*: the admin login that shut the victim down, from the same laptop IP |
| 23:14:18 | soc-tools started again |
| 23:24:06 | Replay dry run over 23:05–23:15: 2 alerts in scope, both missing in IRIS and Shuffle |
| 23:26:02 | Replay: IRIS alert 5 and Shuffle run for rule 5712; Shuffle's comment at 23:26:18.6 |
| 23:26:23 | Replay: IRIS alert 6 and Shuffle run for rule 40112; comment at 23:26:32.4. `2 of 2 replayed without errors`; both Discord messages arrived |

Both alerts were then triaged and closed in IRIS as **True Positive without impact**: alert 5 an authorized test, alert 6 a **benign true positive**. Rule 40112 did exactly its job (failures, then a success, from the same IP is what a successful brute force looks like); the success was the planned admin login. Lesson for milestone 7: attack from Kali and administer from the laptop, so attack traffic and admin logins come from different hosts.

## Findings along the way

The seven Shuffle findings are written up in [tools-vm/shuffle/README.md](../tools-vm/shuffle/README.md#findings). In short:

1. **Every Shuffle install shares one TLS private key** (it ships inside the public frontend image). The lab uses its own certificate.
2. **The official compose file runs orborus in Docker Swarm mode**, which on a non-swarm host pulled and tried to start an unreviewed container (`tenzir/tenzir:main`) that would have listened on every interface. Fixed with three settings.
3. **Catalog apps don't verify TLS by default**, and the AbuseIPDB app stores its key in every run's result (key in the URL).
4. **An hourly health check runs with an admin's API key**, reaches GitHub and even downloads the EICAR test file. Turned off.
5. **A workflow kept the VirusTotal key in plain text**, and every run leaves decrypted keys on disk for a while. Hence the popup → reload → select rule, the purge and the secret scan before every snapshot, and `chmod 750` on the database folder (every local account could read it).
6. **Generated (OpenAPI) apps:** TLS off by default, `http://` added to a URL without a scheme, and a hidden *Custom action* that can call any URL with the key.
7. **The app SDK in the base image can't be imported**, so the first custom-app build crashed at start and the run hung. Fixed in the Dockerfile, plus an import test after every build.

Two lab incidents also happened during this milestone and changed how the lab runs: [soc-tools soft lockups and a DNS outage](incidents/2026-12-04-soc-tools-soft-lockups.md) (VirtualBox's Hyper-V mode; systemd's watchdog restarted `systemd-networkd`, which lost its DNS server), and [Wazuh-SOC hangs](incidents/2026-11-27-wazuh-hang.md): the 12-06 hang was proven to be a **kernel panic** (most likely after a double fault) from the CPU registers VirtualBox saved at power-off. Wazuh-SOC now reboots itself 10 s after a panic and writes kernel messages to a serial-port log on the laptop. A deliberate crash drill proved both: the panic was captured, and monitoring was back about 2 minutes later with nobody touching the VM.

## Metrics

| Path | Time |
|---|---|
| First attack attempt → Wazuh alert | about 2 s |
| Wazuh alert → IRIS alert | under 1 s |
| Wazuh alert → posted to Shuffle | 10 s (planned wait) |
| Shuffle run (MISP down, nothing else to look up) | about 10–17 s |
| First attempt → IRIS comment and Discord message | **about 26 s** |
| Replayed alert → IRIS comment | about 10–17 s after the replay |

A replayed alert's time to case includes the outage (about 16 minutes in the replay test). The `minisoc_replay` field marks those alerts, so milestone 8's metrics can tell the pipeline's speed from the outage.

## Screenshots

| File | Shows |
|---|---|
| [m4-1-attack-target-check.png](screenshots/m4-1-attack-target-check.png) | The target check (hardware address and host-only adapter) gating the 10 SSH attempts |
| [m4-2-outage-detected-not-sent.png](screenshots/m4-2-outage-detected-not-sent.png) | Rule 5712 detected with soc-tools down; IRIS *not reachable* and Shuffle *NOT sent … replay it later* in `integrations.log` |
| [m4-3-replay-send.png](screenshots/m4-3-replay-send.png) | `minisoc-replay.py --send`: 2 of 2 replayed, IRIS alerts 5 and 6, Shuffle execution ids |
| [m4-4-shuffle-run-alert-5.png](screenshots/m4-4-shuffle-run-alert-5.png), [m4-5-shuffle-run-alert-6.png](screenshots/m4-5-shuffle-run-alert-6.png) | The workflow and the two replayed runs: MISP failing as expected, `summary` with `complete: no` |
| [m4-6-iris-alert-5-comment.png](screenshots/m4-6-iris-alert-5-comment.png), [m4-7-iris-alert-6-comment.png](screenshots/m4-7-iris-alert-6-comment.png) | Shuffle's enrichment comments on the IRIS alerts |
| [m4-8-iris-alerts-closed.png](screenshots/m4-8-iris-alerts-closed.png) | Alerts 5 and 6 closed as True Positive without impact |
| [m4-9-discord-enrichment-tests.png](screenshots/m4-9-discord-enrichment-tests.png) | Discord messages from the test alerts (times in Riyadh, 2026-12-06): 8.8.8.8 with VirusTotal and AbuseIPDB (one detection with a good reputation treated as noise), the EICAR hash (VirusTotal 65/73, **HIGH**), hostile text, and the MISP lab indicator with its live match (event 438) |
| [m4-10-discord-live-and-replay.png](screenshots/m4-10-discord-live-and-replay.png) | Discord messages from the MISP-down test (*live check: no answer*), MISP back (*1 match*), the first live alert (20:44 Riyadh = 17:44 UTC) and the two replayed alerts (02:26 Riyadh = 23:26 UTC) |
| [incident-2026-12-06-register-decode.png](screenshots/incident-2026-12-06-register-decode.png) | The hung Wazuh-SOC's CPU positions decoded: `stop_this_cpu` and `delay_tsc`, a kernel panic |
| [incident-2026-12-06-crash-drill-recovery.png](screenshots/incident-2026-12-06-crash-drill-recovery.png) | After the crash drill: new boot, services, integrations and agents back by themselves |

## Topics practised

SOAR design and playbook automation (enrichment, conditional branches, joins), threat-intelligence enrichment with VirusTotal, AbuseIPDB and MISP and how much weight each source deserves, API and webhook security (authentication against alert injection, certificate pinning, keys in headers and not URLs), secrets management in automation tools (where a SOAR leaks keys, and verifying they are gone), input handling for attacker-controlled text, reliability of the alert pipeline (failure logging, retry, replay without duplicates), rules of engagement before an attack test, alert triage and true/benign/false-positive classification, root-cause analysis from system artifacts, and recovery testing. These are part of the security operations, threat intelligence, vulnerability-response automation and incident response material in CompTIA CySA+ CS0-004.

## Still open

- **MISP's admin still has its initial API key.** Delete it the next time MISP runs (MISP doesn't fit in RAM next to Wazuh-SOC and soc-tools, so the live MISP check usually reports *no answer* and `complete: no`).
- **Old revision copies** of the four deleted scratch workflows stay in Shuffle's database (Shuffle doesn't delete revisions). They hold no secrets.
- **TLS inside Shuffle's apps for MISP and IRIS:** the catalog MISP app doesn't verify MISP's self-signed certificate (lab network only). Trusting the lab certificates inside the app images is open, and so is `SHUFFLE_SKIPSSL_VERIFY=false`.
- **The laptop's Sysmon noise** (rules 61634, 92058 and 92213, still from milestone 3) before agent 001 can join the scope.
- **VirtualBox timing stalls** hit both VMs at the same moments (host side, see the incidents). Watch Wazuh-SOC's serial log and its automatic reboots.
- **Screenshot still to add:** IRIS alert 3's comment before and after the Markdown fix.
- **Milestone 5** adds the response step: a block on aegis-victim that Shuffle runs only after the analyst approves it in the workflow.
