# soc-tools (the tools VM)

| Setting | Value |
|---|---|
| OS | Ubuntu Server 24.04.5 (LVM expanded, OpenSSH, no snaps) |
| Host-only IP | 192.168.56.20, fixed (`netplan/60-lab-static.yaml` at `/etc/netplan/`, mode 600). The NAT adapter (enp0s3) stays on DHCP |
| Time | From the lab's NTP server, 192.168.56.105, never the internet (`timesyncd/60-lab-ntp.conf` at `/etc/systemd/timesyncd.conf.d/`) |
| Resources | 4 vCPU, 2.5 GB RAM (resized per milestone), 60 GB growing disk with discard on |
| Boot | About 4 minutes before SSH answers (a ~197 s kernel stall under Hyper-V) |
| Runs | Docker 29.10.1 + Compose v5.8.0 ([daemon.json](../../tools-vm/docker/daemon.json)), [MISP](../../tools-vm/misp/README.md). Later: Shuffle, DFIR-IRIS, Velociraptor. Wazuh agent 003 (4.14.10, held) |
| Rootcheck | Since 2026-12-10: `<ignore type="sregex">^/var/lib/docker/rootfs/</ignore>` appended to agent 003's `ossec.conf` ([excerpt](ossec.conf-rootcheck-docker.excerpt.txt), backup `ossec.conf.bak-2026-12-10-m7s1`). Shuffle's short-lived app containers made the hidden-file check report 336 false "kernel level rootkit" alerts in one scan; the scan now takes 50 s instead of about 23 minutes |
| Login | `labadmin`, `sudo` only: kept out of the `docker` group and removed from `lxd` (both are root-equivalent) |
