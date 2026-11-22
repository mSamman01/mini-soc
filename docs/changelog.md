# Change log

Every change made to the lab, so any change can be explained and undone. Times are UTC.

| Date (UTC) | System | Change | Why | Rollback |
|---|---|---|---|---|
| 2026-11-21 | Wazuh-SOC | Added a systemd override for `wazuh-manager`: start after `wazuh-indexer`, with `TimeoutStartSec=300` (file: [wazuh/manager/systemd](../wazuh/manager/systemd/wazuh-manager.service.d/override.conf)) | The manager failed on every boot. Its 45 s start limit was shorter than the 60 s it needs to start, and the indexer was competing with it for CPU at the same time | Delete `/etc/systemd/system/wazuh-manager.service.d/override.conf`, then run `systemctl daemon-reload` |
| 2026-11-21 | Wazuh-SOC | Took the snapshot `baseline-2026-11-22` while the VM was powered off | Rollback point before any Mini SOC changes | — |
| 2026-11-22 | Wazuh-SOC | Removed the old Shuffle `<integration>` block from `ossec.conf` (backup: `ossec.conf.bak-2026-11-22`) | It pointed at a deleted VM (192.168.56.106) and logged an error every few seconds. It also sent alerts of level 3 and above to an address DHCP could give to another machine | Restore the backup to `/var/ossec/etc/ossec.conf`, then restart `wazuh-manager` |
