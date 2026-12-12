# Suricata on aegis-victim

**What it is:** [Suricata](https://suricata.io) is an open-source network intrusion detection system (IDS) from the OISF. It inspects network traffic against signature rules and writes alerts and protocol records (flows, HTTP, DNS, TLS, files) as JSON lines in `eve.json`. **In this lab:** it watches the victim's host-only interface; the victim's Wazuh agent ships `eve.json` to Wazuh, where the lab's rules also match its records against MISP's indicators.

- **Version:** 8.0.8, from the official OISF PPA (`ppa:oisf/suricata-stable`). Suricata 7 is end of life, and 8.0.8 fixes several CVEs.
- **Runs as:** the `suricata` user (the service drops root after starting), in af-packet capture mode on `enp0s8`, the host-only interface.
- **Rules:** Emerging Threats Open, through `suricata-update`. On 2026-11-23: 69,570 rules in total, 53,593 enabled.

## Changes to /etc/suricata/suricata.yaml (original saved as suricata.yaml.orig)

| Setting | Default | Mini SOC | Why |
|---|---|---|---|
| `HOME_NET` | `[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]` | `[192.168.56.30]` | Only the victim counts as "home". If the whole lab were home, Kali's attacks would count as internal traffic, and the `$EXTERNAL_NET -> $HOME_NET` rules (scans, brute force) would never fire |
| `EXTERNAL_NET` | `!$HOME_NET` | `any` | As in Wazuh's Suricata guide |
| capture `interface` | `eth0` | `enp0s8` | `eth0` doesn't exist on this VM. enp0s8 is the lab network |
| `detect.profile` | `medium` | `low` | Less RAM on a 1.5 GB VM |

Applied with:

```bash
sudo sed -i -E 's|^(\s*)HOME_NET: .*|\1HOME_NET: "[192.168.56.30]"|; s|^(\s*)EXTERNAL_NET: .*|\1EXTERNAL_NET: "any"|; s|^(\s*)- interface: eth0|\1- interface: enp0s8|; s|^(\s*)profile: medium|\1profile: low|' /etc/suricata/suricata.yaml
```

## Log rotation

See `logrotate-suricata`. Logs rotate daily or at 200 MB, and 3 compressed copies are kept.

## Sending Suricata's events to Wazuh

Appended to the victim agent's `/var/ossec/etc/ossec.conf` (backup: `ossec.conf.bak-2026-11-23`):

```xml
<!-- Mini SOC: send Suricata's events to the Wazuh manager -->
<ossec_config>
  <localfile>
    <log_format>json</log_format>
    <location>/var/log/suricata/eve.json</location>
  </localfile>
</ossec_config>
```

The Wazuh manager's built-in Suricata decoder and rules handle the events. In the dashboard, filter on `rule.groups:suricata`.

## What eve.json contains

The EVE log keeps the default event types: `alert`, `anomaly`, `http`, `dns`, `tls`, `fileinfo`, `ssh`, `flow`, `stats` and most other protocols (`frame`, `arp` and `pgsql` are off). This matters for threat intelligence: Wazuh's MISP rules can match *any* connection to a known-bad IP, not only those that also trigger a signature. One HTTP connection gives several records with the same `flow_id` (`http`, `fileinfo`, and `flow` once the connection times out, plus `alert` if a signature fires). Milestone 2 sets their levels; see [docs/m2-threat-intel.md](../docs/m2-threat-intel.md).

## After a boot

- **Suricata needs about 3½ minutes to load its 53,593 rules** before it writes anything, although systemd already shows it as `active`. Before a test, check that eve.json is growing: run `sudo stat -c '%s bytes, modified %y' /var/log/suricata/eve.json` twice, 20 s apart.
- **logrotate can run at boot** when a daily rotation is due (seen on 2026-11-28). With `copytruncate`, it empties eve.json, and Suricata keeps writing to the same file. To check that Suricata is writing to the current file: `sudo ls -l /proc/$(systemctl show suricata -p MainPID --value)/fd | grep log/suricata` must show `eve.json`, not `eve.json.1` and not `(deleted)`.

## Measured

- **RAM:** Suricata uses 449 MB RSS with 53,593 rules and the `low` detection profile. 643 MB is still available on the 1.5 GB VM.
- **Rule build time:** about 4 minutes for suricata-update's test run. The service start was quicker.
