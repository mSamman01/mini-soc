# Wazuh manager (Wazuh-SOC, 192.168.56.105)

Wazuh 4.14.10 all-in-one (indexer, manager, dashboard), hostname `wazuh-manager`. The Wazuh packages are held with `apt-mark hold`; the upgrade routine is in [docs/status.md](../../docs/status.md).

## Files here

| Repo path | Installed at | What it is |
|---|---|---|
| `netplan/60-lab-static.yaml` | `/etc/netplan/60-lab-static.yaml` (600) | Fixed host-only IP .105 |
| `systemd/wazuh-manager.service.d/override.conf` | `/etc/systemd/system/wazuh-manager.service.d/` | Start after the indexer, with a 5-minute start limit |
| `chrony/minisoc.conf` | `/etc/chrony/conf.d/minisoc.conf` | The lab's NTP server |
| `scripts/misp-cdb-export` | `/usr/local/sbin/misp-cdb-export` (root, 755) | Builds the CDB list of MISP IP indicators |
| `systemd/misp-cdb-export.service`, `.timer` | `/etc/systemd/system/` | Runs the export daily at 01:00 UTC, retries every 15 min on failure (8 tries in 3 h) |
| `rules/misp_ioc_rules.xml` | `/var/ossec/etc/rules/misp_ioc_rules.xml` (wazuh:wazuh, 660) | Rules 100200–100205 |
| `ossec.conf-misp-list.excerpt.txt` | `<ruleset>` section of `/var/ossec/etc/ossec.conf` | The `<list>etc/lists/misp-ip</list>` line that registers the list |
| `tests/` | `/home/msamman` (moved from `/home/wazuh` on 2026-12-01) | `wazuh-logtest` test sets and the expected output ([README](tests/README.md)) |
| `scripts/misp-alerts.py` | Anywhere on the manager | Lists recent MISP alerts from `alerts.json` |
| `integrations/custom-iris.py` | `/var/ossec/integrations/custom-iris.py` (root:wazuh, 750) | Sends Wazuh alerts to DFIR-IRIS as IRIS alerts (milestone 3) |
| `ossec.conf-iris-integration.excerpt.txt` | End of `/var/ossec/etc/ossec.conf`, as its own `<ossec_config>` section | The `<integration>` block that runs the script for alerts of level 10 and up |

**Never in the repo:** `/etc/minisoc/misp-export.headers` (MISP's API key), `/etc/minisoc/iris-api.key` (IRIS's API key), and the MISP and IRIS certificates. `.gitignore` covers `*.headers`, `*.key` and `*.pem`.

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
```

**Logins:** `msamman` is the admin account. `wazuh` is the service account the manager runs as: no shell, password locked, no `sudo`. To run something as it, use `sudo -u wazuh <command>`.
