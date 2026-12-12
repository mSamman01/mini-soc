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

# Tests for the account and persistence rules (100300–100313)

| File | What it is |
|---|---|
| `accounts-logtest.txt` | 9 lines from `useradd`, `userdel`, `usermod` and `gpasswd`. Lines 1, 3 and 9 are **real** (aegis-victim: the Aegis setup on 2026-11-17, its cleanup on 2026-12-09, the live test on 2026-12-10); the others are synthetic, in the formats those tools write on Ubuntu 24.04 |
| `accounts-logtest.expected.txt` | The expected filtered `wazuh-logtest` output. Lines 1–8 as recorded on 2026-12-10 00:11 UTC; line 9 written **before** the 100303 fix was installed, then matched by it |
| `accounts-logtest.README.txt` | Short notes and the same command |

The file-integrity rules (100310–100313) can't be tested this way, since their events come from the agent's monitoring; they are tested live with [`test-persistence-detections.sh`](../../../lab-vms/aegis-victim/test-persistence-detections.sh) on aegis-victim, then a search of the alert archive for `mst-test`.

## Running the test

```bash
sudo /var/ossec/bin/wazuh-logtest < accounts-logtest.txt 2>&1 \
  | grep -E 'full event|[[:space:]]id: |[[:space:]]level: |description' \
  | diff -w - accounts-logtest.expected.txt && echo PASS
```

## Expected results

| # | Line | Rule | Level |
|---|---|---|---|
| 1 | `useradd`, UID 1002 | 100300 | 10 |
| 2 | `useradd`, UID 111 (system account) | 5902 only | 8 |
| 3 | `userdel … delete user` | 100301 | 10 |
| 4 | `userdel … removed group` | none | – |
| 5 | `usermod … add 'mst-test' to group 'sudo'` | 100302 | 12 |
| 6 | the shadow-group line of the same change | none (one change, one alert) | – |
| 7 | `gpasswd … to group sudo` (synthetic) | 100303, under 2961 | 12 |
| 8 | `usermod … to group 'users'` (ordinary group) | none | – |
| 9 | `gpasswd … to group lxd` (real) | 100303, under 2960 | 12 |

Line 9 exists because the first version of 100303 (a child of 2961 only) passed lines 1–8 but missed the real `lxd` change in the live test.

# Tests for the scan rules (100206–100208)

| File | What it is |
|---|---|
| `scan-logtest.jsonl` | 30 **synthetic** Suricata records (2026-12-10), modelled on the real milestone 2 records and on Nmap's probes: Kali (192.168.56.40) is the source unless noted. Record 1: an `ET SCAN Potential SSH Scan` alert; 2: a `SURICATA ICMPv4 unknown code` decoder event; 3: a flow summary with `app_proto: ssh`; 4: a flow with `app_proto: failed`; 5: the victim opening a connection **to** Kali with no data (the scenario 4 case); 6–30: 25 probe flows from Kali to closed TCP ports (SYN, then RST) |
| `scan-logtest.expected.txt` | What `wazuh-logtest` returned for it on 2026-12-10 at 21:39 UTC, with the rule file at sha256 `5b4b1b8a1a28d3c115bdfba0b49095f4fb82f1797f8ba0252cc2e60a6b738127` |

## Running the test

On the Wazuh manager, with the test files in the current folder (the rule file must be installed; the manager doesn't need a restart):

```bash
sudo /var/ossec/bin/wazuh-logtest < scan-logtest.jsonl 2>&1 \
  | grep -E "^\s+(id|level|description): '" \
  | diff - scan-logtest.expected.txt && echo PASS
```

It needs 192.168.56.40 on the MISP list. `wazuh-logtest` keeps the history of its session, so the frequency rule 100207 can be tested with one input file.

## Expected results

| # | Record | Rule | Level |
|---|---|---|---|
| 1 | `alert`, ET SCAN Potential SSH Scan | 100202 | 12 |
| 2 | `alert`, SURICATA ICMPv4 unknown code | 100208 | 6 |
| 3 | `flow`, `app_proto: ssh` | 100204 | 5 (unchanged) |
| 4 | `flow`, `app_proto: failed` | 100205 | 10 (unchanged) |
| 5 | `flow`, victim → Kali, no `app_proto` | 100201 | 10 (unchanged: outbound to a MISP IP keeps its level) |
| 6–24 | probe flows 1–19 | 100206 | 5 |
| 25 | probe flow 20 | **100207** | **12** (fires on the 20th probe) |
| 26–30 | probe flows 21–25 | 100206 | 5 (100207 stays quiet for 600 s) |

The milestone 2 set (`misp-logtest-5f.jsonl`) and the account set (`accounts-logtest.txt`) still pass with the new rules (`PASS-5f`, `PASS-accounts`, 2026-12-10 21:39 UTC).

# Tests for the successful-login rule (100209)

| File | What it is |
|---|---|
| `access-logtest.txt` | 3 sshd lines. Line 1 is **real** (aegis-victim, 2026-11-17: `Accepted password for svc_backup from 192.168.56.1`); lines 2 and 3 are synthetic, in the same format: a password login and a key login for `deploy` from 192.168.56.40 |
| `access-logtest.expected.txt` | The expected filtered `wazuh-logtest` output, written **before** the rule was installed (2026-12-11), then matched: PASS |
| `access-sequence-logtest.txt` | 10 synthetic `Failed password for deploy from 192.168.56.40` lines, then one `Accepted password` from the same address. Not a PASS/FAIL test: it shows which rule names a success that follows failures |

## Running the tests

```bash
sudo /var/ossec/bin/wazuh-logtest < access-logtest.txt 2>&1 \
  | grep -E "^\s+(id|level|description): '" \
  | diff - access-logtest.expected.txt && echo PASS

sudo /var/ossec/bin/wazuh-logtest < access-sequence-logtest.txt 2>&1 \
  | grep -E "^\s+id: '" | uniq -c
```

Both need 192.168.56.40 on the MISP list.

## Expected results

| # | Line | Rule | Level |
|---|---|---|---|
| 1 | Password login from 192.168.56.1 (not on the MISP list) | 5715 only | 3 |
| 2 | Password login from 192.168.56.40 | **100209** | 12 |
| 3 | Key login from 192.168.56.40 | **100209** | 12 |

**The sequence** (2026-12-11 23:36 UTC): 7 × 5760, **5763 on the 8th failure**, 2 × 5760, then **40112** "Multiple authentication failures followed by a success." (level 12) on the success. Wazuh tries a matched rule's children in load order, and the stock 40112 loads before the local 100209, so after recent failures 40112 names the success; 100209 covers a single correct login. The live run of scenario 5 behaved the same way.

The milestone 2, step 0 and scenario 2 sets all passed with 100209 installed (`PASS-5f`, `PASS-accounts`, `PASS-scan`, 2026-12-11 23:36 UTC).
