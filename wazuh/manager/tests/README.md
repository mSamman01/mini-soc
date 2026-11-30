# Tests for the MISP rules (100200–100205)

| File | What it is |
|---|---|
| `misp-5f-real-events.jsonl` | 4 **real** Suricata records from one connection: the victim (192.168.56.30) running `curl` against Kali (192.168.56.40:8080) on 2026-11-28 at 00:17:42 UTC. In order: `alert`, `http`, `fileinfo`, `flow` |
| `misp-logtest-5f.jsonl` | The same 4 records, plus 2 synthetic copies of the flow record: one with `app_proto: failed` (like a raw reverse shell) and one with no `app_proto` (like a scan probe) |
| `misp-logtest-5f.expected.txt` | What `wazuh-logtest` returned for `misp-logtest-5f.jsonl` on 2026-11-29, with the rule file at sha256 `0d3a7435b0ea039f66837172597d80a3aad1a892fc80271150a4cc3edfa148c7` |

## Running the test

On the Wazuh manager, with the test files in the current folder:

```bash
sudo /var/ossec/bin/wazuh-logtest < misp-logtest-5f.jsonl 2>&1 \
  | grep -E "^\s+(id|level|description): '" \
  | diff - misp-logtest-5f.expected.txt && echo PASS
```

It only passes while 192.168.56.40 is on the MISP list (MISP test event 438). `wazuh-logtest` loads the rules from disk, so the test also works on a rule change before the manager is restarted.

## Expected results

| # | Record | Rule | Level |
|---|---|---|---|
| 1 | `alert` (ET HUNTING curl User-Agent to Dotted Quad) | 100202 | 12 |
| 2 | `http` | 100201 | 10 |
| 3 | `fileinfo` (Kali is the source) | 100203 | 5 |
| 4 | `flow`, `app_proto: http` | 100204 | 5 |
| 5 | `flow`, `app_proto: failed` (synthetic) | 100205 | 10 |
| 6 | `flow`, no `app_proto` (synthetic) | 100201 | 10 |

The test events contain only lab addresses.

## IRIS integration test alert

| File | What it is |
|---|---|
| `iris-misp-test-alert.json` | Record 1 of `misp-5f-real-events.jsonl`, wrapped as a Wazuh alert for rule 100202 (level 12, groups `misp` and `threat_intel`, agent 002 aegis-victim, alert ID `TEST-m3-misp-path`). Used on 2026-12-01 to test the MISP path of `custom-iris.py` |

Run it as the Wazuh service account, from a place `wazuh` can read (such as `/tmp`):

```bash
sudo -u wazuh /var/ossec/integrations/custom-iris.py /tmp/iris-misp-test-alert.json
sudo grep -a custom-iris /var/ossec/logs/integrations.log | tail -1
```

Expected in IRIS: a new alert with severity High, IOC 192.168.56.40 (`ip-dst`, TLP:AMBER) and asset aegis-victim. It needs 192.168.56.40 on the MISP list and IRIS running.
