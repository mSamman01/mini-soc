# Kali (attacker VM)

**What it is:** [Kali Linux](https://www.kali.org) is a Linux distribution for penetration testing that ships with attack tools. The ones used here: [Nmap](https://nmap.org), a network scanner that finds hosts, open ports, the services behind them and the operating system (scenario 2), and [Hydra](https://github.com/vanhauser-thc/thc-hydra), a password-guessing tool for login services such as SSH (scenarios 1 and 5); `curl` and Python's built-in web server served the EICAR test file and received the beacon. **In this lab:** the attacker VM. It only ever targets aegis-victim, and the scenario scripts check the target before they run.

| Setting | Value |
|---|---|
| Host-only IP | 192.168.56.40 (fixed, NetworkManager connection "Wired connection 2" on eth1) |
| NAT | eth0 (unplug it during attacks: `VBoxManage controlvm "<vm>" setlinkstate1 off`) |
| RAM | 1 GB, boots to the console (no desktop) |
| Login | kali / kali (accepted risk, lab only). SSH only allows it from the laptop (192.168.56.1). See `sshd_config.d/10-lab.conf` |
| Lab MAC (eth1) | `08:00:27:12:e0:84` |
| Time | From 192.168.56.105 via systemd-timesyncd (`timesyncd/minisoc.conf`). Timezone America/New_York, so Kali's own logs show local time, 5 h behind UTC |

## Time sync (fixed 2026-11-28)

The VirtualBox Guest Additions service declares `Conflicts=systemd-timesyncd.service`, so systemd dropped timesyncd at every boot and Kali drifted about 9 s. Guest Additions are masked so timesyncd can run (details: [incident](../../docs/incidents/2026-11-28-kali-clock.md)):

```bash
sudo systemctl mask --now virtualbox-guest-utils
sudo systemctl enable --now systemd-timesyncd
```

- The first sync comes 2 to 4½ minutes after boot (4 min 20 s on 2026-12-10, with the clock 2.5 s off before it). Before an attack, `timedatectl` must show `System clock synchronized: yes`; the scenario scripts refuse to run until it does.
- Trade-off: no VirtualBox shared folders or guest properties on Kali.
- Undo: `sudo systemctl unmask virtualbox-guest-utils && sudo systemctl start virtualbox-guest-utils`.
- **Use the snapshot `lab-ready-2026-11-28`.** The older `lab-ready-2026-11-23` predates the NTP fixes.

## Fixed IP (NetworkManager)

```bash
sudo nmcli connection modify "Wired connection 2" ipv4.method manual ipv4.addresses 192.168.56.40/24 ipv4.gateway "" ipv4.dns ""
sudo nmcli device reapply eth1
```

## Desktop on and off

- Boot to the console from now on: `sudo systemctl set-default multi-user.target`
- Start the desktop once: `sudo systemctl isolate graphical.target`
- Boot to the desktop again: `sudo systemctl set-default graphical.target` (Kali needs about 2 GB RAM for this)
