# Scenario 2: port scan and service discovery from Kali

Run on 2026-12-10 (UTC; 2026-12-11 in Riyadh). Write-up: [docs/m7-scenarios.md](../../docs/m7-scenarios.md#scenario-2-port-scan-and-service-discovery-from-kali). Playbook: [playbooks/port-scan.md](../../playbooks/port-scan.md).

## The attack

[`attack-port-scan.sh`](attack-port-scan.sh) (sha256 `b0e2400815f2b416c9a8f53e5f058b597aede2ec568a9b24388f5cdd331d6edb`) runs on Kali as the `kali` user. It sends nothing unless four guards pass:

1. the machine is Kali;
2. Kali's clock is synced to the lab time server (`timedatectl show -p NTPSynchronized`);
3. Kali's NAT adapter (`eth0`) has no link, so nothing can leave the lab;
4. 192.168.56.30 answers ARP with aegis-victim's MAC address, `08:00:27:63:54:bf`.

Then it asks for the sudo password (Nmap's SYN scan and OS detection need root) **before** printing the start time, and runs the milestone 1 command plus `-n`:

```bash
sudo nmap -sS -sV -O -T4 -n 192.168.56.30 -oN ~/scenario2-nmap.txt
```

SYN scan of the 1,000 most common TCP ports, service versions on open ports, an OS guess, no DNS lookups, and Nmap's report kept on Kali. The guard's ARP check pings the victim once, which Suricata reports too (`GPL ICMP PING *NIX`).

## How to run it

```powershell
scp scenarios\2-port-scan\attack-port-scan.sh kali@192.168.56.40:/tmp/
ssh -t kali@192.168.56.40 "cd /tmp && echo 'b0e2400815f2b416c9a8f53e5f058b597aede2ec568a9b24388f5cdd331d6edb  attack-port-scan.sh' | sha256sum -c && bash attack-port-scan.sh"
scp kali@192.168.56.40:scenario2-nmap.txt _incoming\
```

Before it: Wazuh-SOC with rules 100206–100208 installed, the victim (Suricata writing `eve.json`) and Kali running, soc-tools off; NAT cables of Kali and the victim unplugged (`VBoxManage modifyvm <vm> --cable-connected1 off` while the VM is off). Afterwards, wait 3–5 minutes for the flow records before hunting.

## Result of the 2026-12-10 run

Start 21:57:03.577Z, end 21:57:15.612Z (11.97 s). 22/tcp open (OpenSSH 9.6p1 Ubuntu 3ubuntu13.20), 999 closed, no exact OS match.

## Expected detections (measured 2026-12-10)

| Rule | Level | Count | First after the start |
|---|---|---|---|
| 100202 (MISP IOC + Suricata signature: ET SCAN …, guard ping) | 12 | 12 | about 1 s |
| 100205 (Nmap `-O` UDP probe, unidentified protocol) | 10 | 5 | about 37 s |
| 100207 (scan summary) | 12 | 1 | 3 min 14 s |
| 100200 (`ssh` record of the `-sV` probe) | 10 | 1 | 3 min 15 s (written at flow end) |
| **Total at level 10+ (these become IRIS alerts and Shuffle runs)** | | **19** | |
| 100206 (probe records), 100208 (Suricata decoder events), 100204 (flow summary) | 5, 6, 5 | 1,064, 39, 1 | |

Plus, about 5 minutes after the guard ping, its ICMP flow record (100206, level 5).
