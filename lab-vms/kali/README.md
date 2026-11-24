# Kali (attacker VM)

| Setting | Value |
|---|---|
| Host-only IP | 192.168.56.40 (fixed, NetworkManager connection "Wired connection 2" on eth1) |
| NAT | eth0 (unplug it during attacks: `VBoxManage controlvm "<vm>" setlinkstate1 off`) |
| RAM | 1 GB, boots to the console (no desktop) |
| Login | kali / kali (accepted risk, lab only). SSH only allows it from the laptop (192.168.56.1). See `sshd_config.d/10-lab.conf` |

## Fixed IP (NetworkManager)

```bash
sudo nmcli connection modify "Wired connection 2" ipv4.method manual ipv4.addresses 192.168.56.40/24 ipv4.gateway "" ipv4.dns ""
sudo nmcli device reapply eth1
```

## Desktop on and off

- Boot to the console from now on: `sudo systemctl set-default multi-user.target`
- Start the desktop once: `sudo systemctl isolate graphical.target`
- Boot to the desktop again: `sudo systemctl set-default graphical.target` (Kali needs about 2 GB RAM for this)
