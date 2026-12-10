# Scenario 1: SSH brute force from Kali

Run on 2026-12-10. Write-up: [docs/m7-scenarios.md](../../docs/m7-scenarios.md#scenario-1-ssh-brute-force-from-kali). Playbook: [playbooks/ssh-brute-force.md](../../playbooks/ssh-brute-force.md).

## The attack

[`attack-ssh-bruteforce.sh`](attack-ssh-bruteforce.sh) (sha256 `a77b452c6f84a2a522ddfaafb578d45fe8e7290d7c2b707992fbfb7c838baacd`) runs on Kali as the `kali` user. It sends nothing unless four guards pass:

1. the machine is Kali;
2. Kali's clock is synced to the lab time server (`timedatectl show -p NTPSynchronized`);
3. Kali's NAT adapter (`eth0`) has no link, so nothing can leave the lab;
4. 192.168.56.30 answers ARP with aegis-victim's MAC address, `08:00:27:63:54:bf`.

Then Hydra tries 6 usernames (`root admin ubuntu test oracle labadmin`) with 8 common passwords, 48 guesses with 4 parallel connections, against `ssh://192.168.56.30` only, and prints the start and end time in UTC with milliseconds. The guard's ARP check pings the victim once, which Suricata reports too (`GPL ICMP PING *NIX`).

The run of 2026-12-10 was a **failed** brute force on purpose (none of the passwords is right): the question "did the attacker get in, and what did they do?" is scenario 5's.

## How to run it

```powershell
scp scenarios\1-ssh-bruteforce\attack-ssh-bruteforce.sh kali@192.168.56.40:/tmp/
ssh -t kali@192.168.56.40 "cd /tmp && echo 'a77b452c6f84a2a522ddfaafb578d45fe8e7290d7c2b707992fbfb7c838baacd  attack-ssh-bruteforce.sh' | sha256sum -c && bash attack-ssh-bruteforce.sh"
```

Before it: Wazuh-SOC, the victim (Suricata writing `eve.json`) and Kali running, soc-tools off; NAT links of Kali and the victim unplugged (`VBoxManage controlvm <vm> setlinkstate1 off`).

## Expected detections (measured 2026-12-10)

| Rule | Count | First after the start |
|---|---|---|
| 100200 (MISP IOC on Suricata SSH records), 100202 (MISP IOC + Suricata signature) | 25, 3 | about 2 s |
| 5763 (brute force, real accounts) | 1 | about 6 s |
| 5551 (PAM, multiple failures) | 3 | about 8 s |
| 5712 (brute force, non-existent users) | 1 | about 10 s |
| Total at level 10+ (these become IRIS alerts and Shuffle runs) | **33** | |
| Lower levels (5710, 5503, 5760, 100204 flow summaries) | 124 | |
