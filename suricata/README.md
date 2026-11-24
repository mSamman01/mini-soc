# Suricata on aegis-victim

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

## Measured

- **RAM:** Suricata uses 449 MB RSS with 53,593 rules and the `low` detection profile. 643 MB is still available on the 1.5 GB VM.
- **Rule build time:** about 4 minutes for suricata-update's test run. The service start was quicker.
