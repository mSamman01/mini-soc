# Wazuh manager (Wazuh-SOC, 192.168.56.105)

**What it is:** [Wazuh](https://wazuh.com) is an open-source security platform that works as a SIEM (security information and event management) and XDR. Agents on the endpoints send logs and system events to the **manager**, which decodes them and matches them against rules; the **indexer** (based on OpenSearch) stores the alerts, and the **dashboard** searches and charts them. *Active response* lets the manager run a script on an agent, such as a firewall block. **In this lab:** the SIEM at the centre. It collects the logs of the victim (agent 002), the tools VM (003) and the laptop (001), runs the stock rules and the lab's own, sends every alert of level 10 or more to DFIR-IRIS and Shuffle, and carries out the block the analyst approves.

Wazuh 4.14.10 all-in-one (indexer, manager, dashboard), hostname `wazuh-manager`. The Wazuh packages are held with `apt-mark hold`; the upgrade routine is in [docs/status.md](../../docs/status.md).

## Files here

| Repo path | Installed at | What it is |
|---|---|---|
| `netplan/60-lab-static.yaml` | `/etc/netplan/60-lab-static.yaml` (600) | Fixed host-only IP .105 |
| `systemd/wazuh-manager.service.d/override.conf` | `/etc/systemd/system/wazuh-manager.service.d/` | Start after the indexer, with a 5-minute start limit |
| `chrony/minisoc.conf` | `/etc/chrony/conf.d/minisoc.conf` | The lab's NTP server |
| `scripts/misp-cdb-export` | `/usr/local/sbin/misp-cdb-export` (root, 755) | Builds the CDB list of MISP IP indicators |
| `systemd/misp-cdb-export.service`, `.timer` | `/etc/systemd/system/` | Runs the export daily at 01:00 UTC, retries every 15 min on failure (8 tries in 3 h) |
| `rules/misp_ioc_rules.xml` | `/var/ossec/etc/rules/misp_ioc_rules.xml` (wazuh:wazuh, 660) | Rules 100200–100209: MISP indicator matches (100200–100205, 2026-11-28); since 2026-12-10, scans from a MISP-listed IP: per-probe records at level 5 (100206), one scan alert per burst (100207, level 12, T1046) and Suricata decoder events at level 6 (100208); since 2026-12-11, **a successful SSH login from a MISP-listed IP** (100209, child of 5715, level 12, T1078/T1021.004; after recent failures Wazuh's own 40112 names the success instead, [tests](tests/README.md)). sha256 `e697a9b2…5c61996dfc0` (previous `5b4b1b8a…6b738127`, backup `/root/misp_ioc_rules.xml.bak-2026-12-11-m7s5` on the manager) |
| `rules/minisoc_persistence_rules.xml` | `/var/ossec/etc/rules/minisoc_persistence_rules.xml` (wazuh:wazuh, 660) | Rules 100300–100313: account changes, privileged-group changes and persistence locations (milestone 7 step 0, [write-up](../../docs/m7-scenarios.md)). The file rules need the victim's real-time monitoring ([excerpt](../../lab-vms/aegis-victim/ossec.conf-syscheck-persistence.excerpt.txt)) |
| `rules/minisoc_download_rules.xml` | `/var/ossec/etc/rules/minisoc_download_rules.xml` (wazuh:wazuh, 660) | Rule 100400 (2026-12-11, milestone 7 scenario 3, [write-up](../../docs/m7-scenarios.md#scenario-3-eicar-test-file-downloaded-from-a-misp-listed-host)): a new or changed file under `/home/<user>/Downloads/` (children of 554 and 550) at level 10, T1105, so its hashes reach Shuffle (VirusTotal) and IRIS. Needs the victim's real-time monitoring of `~/Downloads` ([excerpt](../../lab-vms/aegis-victim/ossec.conf-syscheck-downloads.excerpt.txt)). Tested live with a harmless file (12 ms); file events can't be fed to `wazuh-logtest` |
| `ossec.conf-misp-list.excerpt.txt` | `<ruleset>` section of `/var/ossec/etc/ossec.conf` | The `<list>etc/lists/misp-ip</list>` line that registers the list |
| `tests/` | `/home/msamman` (moved from `/home/wazuh` on 2026-12-01) | `wazuh-logtest` test sets and the expected output ([README](tests/README.md)) |
| `scripts/alert-archive-grep.py` | Copied to `/tmp`, run with Wazuh's Python, removed | Read-only search of the daily alert archive (`/var/ossec/logs/alerts/`), in date order, with totals by rule, agent and day |
| `scripts/misp-alerts.py` | Anywhere on the manager | Lists recent MISP alerts from `alerts.json` |
| `integrations/custom-iris.py` | `/var/ossec/integrations/custom-iris.py` (root:wazuh, 750) | Sends Wazuh alerts to DFIR-IRIS as IRIS alerts (milestone 3) |
| `ossec.conf-iris-integration.excerpt.txt` | End of `/var/ossec/etc/ossec.conf`, as its own `<ossec_config>` section | The `<integration>` block that runs the script for alerts of level 10 and up |
| `integrations/custom-shuffle.py` | `/var/ossec/integrations/custom-shuffle.py` (root:wazuh, 750) | Sends in-scope alerts to the Shuffle workflow `minisoc-enrich` (milestone 4) |
| `integrations/shuffle-webhook.example.json` | Template for `/etc/minisoc/shuffle-webhook.json` (root:wazuh, 640) | The webhook URL and its secret header, as placeholders |
| `ossec.conf-shuffle-integration.excerpt.txt` | End of `ossec.conf`, after the IRIS block | The `<integration>` block that runs `custom-shuffle.py` for alerts of level 10 and up |
| `integrations/minisoc-replay.py` | `/var/ossec/integrations/minisoc-replay.py` (root:wazuh, 750) | Sends stored alerts that missed IRIS or Shuffle during an outage (dry run by default) |
| `sysctl/90-minisoc-panic.conf` | `/etc/sysctl.d/90-minisoc-panic.conf` (644) | Reboot 10 s after a kernel panic instead of staying frozen |
| `grub/90-minisoc-serial.cfg` | `/etc/default/grub.d/90-minisoc-serial.cfg` (644), then `sudo update-grub` | Kernel messages also go to COM1, which VirtualBox writes to `serial-console.log` in the VM's Logs folder on the laptop |
| `ossec.conf-active-response.excerpt.txt` | `<global>` `<white_list>` entries, and its own `<command>` and `<active-response>` blocks in `ossec.conf` | The response command `minisoc-block` (firewall-drop, 600 s), bound to agent 002 and to rule 100999, which never fires: only an API request starts it (milestone 5) |

**Never in the repo:** `/etc/minisoc/misp-export.headers` (MISP's API key), `/etc/minisoc/iris-api.key` (IRIS's API key), `/etc/minisoc/shuffle-webhook.json` (Shuffle's webhook URL and secret header), and the MISP, IRIS and Shuffle certificates. `.gitignore` covers `*.headers`, `*.key`, `*.pem` and `shuffle-webhook.json`.

## MISP integration: setting it up from scratch

1. **In MISP:** create a user with the *Read Only* role and give it an API key that is read-only, limited to *Allowed IPs* `192.168.56.105`, with an expiry date.
2. **MISP's certificate on Wazuh:** copy MISP's `cert.pem` to `/etc/minisoc/misp-cert.pem` (`/etc/minisoc` 755, the file 644), then compare its fingerprint with the one recorded for MISP:
   ```bash
   openssl x509 -noout -fingerprint -sha256 -in /etc/minisoc/misp-cert.pem
   ```
3. **The API key:** create `/etc/minisoc/misp-export.headers` (root, mode 600) with `sudoedit`, so the key never appears on screen or in shell history. It holds the request headers for curl's `-H @file`: `Authorization: <key>`, `Accept: application/json` and `Content-Type: application/json`.
4. **The script and the list:** install the script, run it once without `--restart` (`sudo /usr/local/sbin/misp-cdb-export`), and add the `<list>etc/lists/misp-ip</list>` line to `ossec.conf`'s `<ruleset>` (back up `ossec.conf` first).
5. **The rules:** copy `misp_ioc_rules.xml` to `/var/ossec/etc/rules/` (wazuh:wazuh, 660), then check the configuration and restart:
   ```bash
   sudo /var/ossec/bin/wazuh-analysisd -t && sudo systemctl restart wazuh-manager
   ```
6. **The timer:** copy the `.service` and `.timer` files to `/etc/systemd/system/`, then `sudo systemctl daemon-reload && sudo systemctl enable --now misp-cdb-export.timer`.
7. **Test** with the test sets in `tests/`.

## IRIS integration: setting it up from scratch

What the script does and why: [docs/m3-case-management.md](../../docs/m3-case-management.md).

1. **In IRIS:** a group with only *alerts_read* and *alerts_write*, a user `wazuh-integration` in that group only (customer IrisInitialClient), and its API key. Check that its web login is refused.
2. **IRIS's certificate on Wazuh:** copy IRIS's `minisoc_cert.pem` to `/etc/minisoc/iris-cert.pem` (root:root, 644), then compare its fingerprint with the one in [tools-vm/iris](../../tools-vm/iris/README.md):
   ```bash
   openssl x509 -noout -fingerprint -sha256 -in /etc/minisoc/iris-cert.pem
   ```
3. **The API key:** create `/etc/minisoc/iris-api.key` with `sudoedit`, holding only the key, then `sudo chown root:wazuh` and `sudo chmod 640` it. The script runs as `wazuh` and reads it; nobody else can.
4. **The script:** copy it with `scp`, compare `sha256sum` with the repo's, then `sudo install -o root -g wazuh -m 750 custom-iris.py /var/ossec/integrations/custom-iris.py`.
5. **Test by hand before switching on**, as the service account, from a folder `wazuh` can read:
   ```bash
   sudo -u wazuh /var/ossec/integrations/custom-iris.py /tmp/iris-misp-test-alert.json
   sudo grep -a custom-iris /var/ossec/logs/integrations.log | tail -3
   ```
6. **Switch on:** back up `ossec.conf`, append the block from `ossec.conf-iris-integration.excerpt.txt`, then `sudo /var/ossec/bin/wazuh-analysisd -t && sudo systemctl restart wazuh-manager`. `ossec.log` should show `Enabling integration for: 'custom-iris.py'`, and `wazuh-integratord` should run as `wazuh`.

## Shuffle integration: setting it up from scratch

What the script and the workflow do and why: [docs/m4-automation.md](../../docs/m4-automation.md). The workflow itself: [tools-vm/shuffle](../../tools-vm/shuffle/README.md).

1. **In Shuffle:** stop the `minisoc-enrich` webhook, set its *Authentication headers* to one line `X-Minisoc-Key=<value>` (a new random value: `openssl rand -hex 24`; keep it where you keep secrets), save, start, and save again. From soc-tools, a call without the header or with a wrong value must get `401` *Bad authentication headers*.
2. **Shuffle's certificate on Wazuh:** copy soc-tools' `/opt/shuffle/certs/minisoc_cert.pem` to `/etc/minisoc/shuffle-cert.pem` (root:root, 644), then compare its fingerprint with the one in [tools-vm/shuffle](../../tools-vm/shuffle/README.md):
   ```bash
   openssl x509 -noout -fingerprint -sha256 -in /etc/minisoc/shuffle-cert.pem
   ```
3. **The webhook settings:** create `/etc/minisoc/shuffle-webhook.json` with `sudoedit`, shaped like `integrations/shuffle-webhook.example.json` (the webhook URL, `"header_name": "X-Minisoc-Key"`, the value), then `sudo chown root:wazuh` and `sudo chmod 640` it. The script refuses any URL that isn't the lab's Shuffle webhook.
4. **The scripts:** copy `custom-shuffle.py` and `minisoc-replay.py` with `scp`, compare `sha256sum` with the repo's, then `sudo install -o root -g wazuh -m 750 <file> /var/ossec/integrations/<file>`.
5. **Test by hand before switching on**, as the service account, with a test alert from [shuffle-workflows/test-alerts](../../shuffle-workflows/test-alerts/README.md). The script returns at once; its log line appears about 10 s later:
   ```bash
   sudo -u wazuh /var/ossec/integrations/custom-shuffle.py /tmp/t7-iris-alert-3.json
   sleep 15; sudo grep -a custom-shuffle /var/ossec/logs/integrations.log | tail -3
   ```
6. **Switch on:** back up `ossec.conf`, append the block from `ossec.conf-shuffle-integration.excerpt.txt` after the IRIS block, then `sudo /var/ossec/bin/wazuh-analysisd -t && sudo systemctl restart wazuh-manager`. `ossec.log` should show `Enabling integration for: 'custom-shuffle.py'`.

## After an outage: replaying missed alerts

When soc-tools was off, `integrations.log` says `IRIS not reachable` and `NOT sent to Shuffle … replay it later`. Once soc-tools is back and settled, pick the narrowest time window (UTC) around the outage:

```bash
sudo -u wazuh /var/ossec/integrations/minisoc-replay.py --since 2026-12-06T23:05 --until 2026-12-06T23:15          # dry run: lists what would be sent
sudo -u wazuh /var/ossec/integrations/minisoc-replay.py --since 2026-12-06T23:05 --until 2026-12-06T23:15 --send   # sends, 20 s apart
```

It skips alerts IRIS already has (exact Wazuh id) or Shuffle already got (the log), stops if IRIS can't be asked, refuses more than 25 alerts (`--max`) or a window over 7 days, and marks what it sends with a `minisoc_replay` field.

## Active response (milestone 5)

Why and how it was tested: [docs/m5-response.md](../../docs/m5-response.md). The analyst's side: [playbooks/contain-attacking-ip.md](../../playbooks/contain-attacking-ip.md).

- **The command:** `minisoc-block` runs Wazuh's `firewall-drop` (an `iptables` DROP rule in INPUT and FORWARD on the agent) with a 600 s timeout; `ar.conf` lists it as `minisoc-block600`. It is bound to **agent 002 only** and to **rule 100999**, which no rule uses, so no alert starts it by itself: only `PUT /active-response?agents_list=002` does. Rule **651** logs each block and rule **652** each automatic unblock (both level 3).
- **`<white_list>`** in `<global>`: 192.168.56.1, .20, .30, .105 and 10.0.2.0/24. It only protects responses that a rule starts, **not API requests**, so the Shuffle app *Wazuh Lab* enforces the same list itself.
- **The API account `shuffle-responder`** (created in *Server management → Security*): role 100 `minisoc-responder` with policy 100 `minisoc-ar-agent002`, `active-response:command` on `agent:id:002`, nothing else; `rbac_mode` is white (everything else denied). It can't list agents or read alerts. **Accepted risk:** RBAC can't limit which command it starts on agent 002.
- **The other agents refuse responses themselves:** `<active-response><disabled>yes</disabled>` in the agents' own `ossec.conf` on the laptop (001) and soc-tools (003), so the API refuses them for every user, admin included (error 1750).
- **Checks:**
  ```bash
  sudo grep -E 'id.:.65[12].' /var/ossec/logs/alerts/alerts.json | tail -n 4 | grep -oE 'timestamp.:.[^,]*|description.:.[^,]*|srcip.:.[^,]*'   # last blocks and unblocks
  sudo grep shuffle-responder /var/ossec/logs/api.log | tail -n 10                                                                       # what the responder account asked for
  ```
  On the victim: `sudo iptables -S INPUT | grep DROP` and `sudo tail /var/ossec/logs/active-responses.log`.
- **Undo the whole response setup:** restore `/root/ossec.conf.bak-2026-12-07-m5`, restart the manager, delete the user, role and policy (in that order), and restore the agents' `ossec.conf` backups (`ossec.conf.bak-2026-12-07-m5` on each).
- **Still open:** the API listens on every interface (port 55000) and Kali can reach it: allow only .1 and .20.

## If Wazuh-SOC hangs or reboots by itself

Since 2026-12-06 a kernel panic reboots the VM after 10 s, and kernel messages also go to `C:\Users\misse\VirtualBox VMs\Wazuh-SOC\Logs\serial-console.log` on the laptop. **After a hang that needed a power-off, copy that file before starting the VM again** (VirtualBox may start it over at power-on; a reboot by the guest keeps it). Then: `sudo journalctl --list-boots` (was there an unplanned reboot?), `sudo journalctl -b -1 -n 25` (how the last boot ended), and the register dump at the end of the hung run's `VBox.log`. The analysis of the 2026-12-06 panic: [incident](../../docs/incidents/2026-11-27-wazuh-hang.md).

## Day to day

```bash
sudo systemctl start misp-cdb-export.service            # refresh the list now
journalctl -u misp-cdb-export.service -n 20             # what the last runs did
systemctl list-timers misp-cdb-export.timer             # next scheduled run
sudo python3 scripts/misp-alerts.py 30                  # MISP alerts from the last 30 minutes
```

In the dashboard: Threat Hunting → Events, search `rule.id:(100200 or 100201 or 100202 or 100203 or 100204 or 100205)`.

```bash
sudo grep -a custom-iris /var/ossec/logs/integrations.log | tail -20   # what reached IRIS, and what was skipped (the log has a few binary bytes, hence -a)
sudo grep -a custom-shuffle /var/ossec/logs/integrations.log | tail -20   # what reached Shuffle (with its execution id), skipped, or wasn't sent
```

**Logins:** `msamman` is the admin account. `wazuh` is the service account the manager runs as: no shell, password locked, no `sudo`. To run something as it, use `sudo -u wazuh <command>`.
