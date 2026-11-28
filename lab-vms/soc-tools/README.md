# soc-tools (the tools VM)

| Setting | Value |
|---|---|
| OS | Ubuntu Server 24.04.5 (LVM expanded, OpenSSH, no snaps) |
| Host-only IP | 192.168.56.20, fixed (`netplan/60-lab-static.yaml` at `/etc/netplan/`, mode 600). The NAT adapter (enp0s3) stays on DHCP |
| Time | From the lab's NTP server, 192.168.56.105, never the internet (`timesyncd/60-lab-ntp.conf` at `/etc/systemd/timesyncd.conf.d/`) |
| Resources | 4 vCPU, 2.5 GB RAM (resized per milestone), 60 GB growing disk with discard on |
| Boot | About 4 minutes before SSH answers (a ~197 s kernel stall under Hyper-V) |
| Runs | Docker 29.10.1 + Compose v5.8.0 ([daemon.json](../../tools-vm/docker/daemon.json)), [MISP](../../tools-vm/misp/README.md). Later: Shuffle, DFIR-IRIS, Velociraptor. Wazuh agent 003 (4.14.10, held) |
| Login | `labadmin`, `sudo` only: kept out of the `docker` group and removed from `lxd` (both are root-equivalent) |
