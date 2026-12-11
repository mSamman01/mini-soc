# Scenario 3: EICAR test file downloaded on aegis-victim from a MISP-listed host

Run on 2026-12-11 (UTC). Write-up: [docs/m7-scenarios.md](../../docs/m7-scenarios.md#scenario-3-eicar-test-file-downloaded-from-a-misp-listed-host). Playbook: [playbooks/malicious-file-download.md](../../playbooks/malicious-file-download.md).

**Merged with the planned scenario 4** (connection to a lab IP that MISP lists as malicious): Kali (192.168.56.40) is MISP test indicator event 438, so the download is also "a connection to a known-bad host". One run covers both (the user's decision, 2026-12-11).

## The two scripts

The EICAR anti-virus test file is 68 bytes of harmless text that every antivirus product reports on purpose, so it stands in for malware. **Neither script holds the EICAR string itself**: `serve-eicar.sh` builds the file from base64 and checks its SHA-256, so Windows Defender on the laptop never flags the repository.

| Script | Runs on | sha256 | What it does |
|---|---|---|---|
| [`serve-eicar.sh`](serve-eicar.sh) | Kali, as `kali` | `aa6ff4452e40ffcb91676018d0150d2c00ffdda978f60ec106eb4bd2402fb4b4` | Builds `eicar.com` in a fresh folder that holds nothing else, checks it is EICAR (SHA-256 `275a021b…51fd0f`) and serves only that folder with Python's web server on 192.168.56.40:8080 for 600 s |
| [`download-eicar.sh`](download-eicar.sh) | aegis-victim, as `labadmin` (no sudo) | `717bcfc96aecb4166d6662805a730e4d27568f4c746b357199a03887fcbf1e22` | Plays a user who downloads a file: `curl` (default User-Agent, kept on purpose) fetches `http://192.168.56.40:8080/eicar.com` into `~/Downloads`, prints UTC start and end times and checks the hash. The file is never run |

Guards, each script stops before sending anything if one fails:

| Guard | `serve-eicar.sh` (Kali) | `download-eicar.sh` (victim) |
|---|---|---|
| Right machine | hostname `kali` | hostname `aegis-victim` |
| Clock synced to the lab time server | yes | yes |
| NAT adapter unplugged | `eth0` has no carrier | every adapter except `lo` and `enp0s8` has no carrier |
| The other side | 192.168.56.40 is on `eth1` (the server binds to it only) | 192.168.56.40 answers ARP with Kali's MAC `08:00:27:12:e0:84` (after one ping) |
| Target | — | `~/Downloads` exists and holds no `eicar.com` yet |

## How to run it

Before it: Wazuh-SOC with rule 100400 installed; the victim with real-time monitoring of `~/Downloads` ([excerpt](../../lab-vms/aegis-victim/ossec.conf-syscheck-downloads.excerpt.txt)) and Suricata writing `eve.json`; Kali running; soc-tools off; NAT cables of Kali and the victim unplugged (`VBoxManage modifyvm <vm> --cable-connected1 off` while the VM is off).

```powershell
scp scenarios/3-eicar-download/serve-eicar.sh kali@192.168.56.40:~/
scp scenarios/3-eicar-download/download-eicar.sh labadmin@192.168.56.30:/tmp/
```

On Kali, then (once it shows `SERVER START`) on the victim:

```bash
echo "aa6ff4452e40ffcb91676018d0150d2c00ffdda978f60ec106eb4bd2402fb4b4  serve-eicar.sh" | sha256sum -c - && bash serve-eicar.sh
echo "717bcfc96aecb4166d6662805a730e4d27568f4c746b357199a03887fcbf1e22  /tmp/download-eicar.sh" | sha256sum -c - && bash /tmp/download-eicar.sh
```

Wait about 5 minutes before hunting: Suricata writes the guard ping's ICMP flow record only when it times out.

## Result of the 2026-12-11 run

Server start 14:25:03.615Z; download **14:25:27.037Z–14:25:27.084Z**, curl exit 0, 68 bytes, SHA-256 matches EICAR. Kali logged one request, `192.168.56.30 "GET /eicar.com HTTP/1.1" 200` (in Kali's local time zone, UTC−5).

## Expected detections (measured 2026-12-11)

| Rule | Level | Count | When | What |
|---|---|---|---|---|
| **100400** | **10** | 1 | **+71 ms** | New file in a Downloads folder, with its MD5, SHA-1 and SHA-256 (Wazuh real-time file monitoring) |
| 100202 | 12 | 1 | +3.6 s | MISP IOC + Suricata signature `ET HUNTING curl User-Agent to Dotted Quad` |
| 100201 | 10 | 1 | +3.6 s | `http` record to the MISP-listed destination |
| 100203 | 5 | 1 | +3.6 s | `fileinfo` record for `/eicar.com` |
| 100204 | 5 | 1 | +1 min 23 s | Flow summary of the HTTP connection |
| 100201 | 10 | 1 | +5 min 19 s | The guard ping's ICMP flow to the MISP-listed IP (an artefact of the guard, not the attack) |
| **Total at level 10+ (IRIS alerts and Shuffle runs)** | | **4** | | |

**No Suricata signature names the file.** The ET Open rules that mention EICAR need a MIME part with a 78-character `name=` (sid 2022932/2022933) or a Kaspersky `X-Powered-By` header; a plain HTTP download matches neither. The verdict comes from the host side: the file's hash, looked up on VirusTotal by Shuffle (65/73 engines, `virus.eicar/test`).
