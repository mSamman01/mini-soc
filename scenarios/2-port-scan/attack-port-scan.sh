#!/usr/bin/env bash
# Mini SOC, scenario 2: port scan and service discovery from Kali against aegis-victim (lab only).
#
# Runs on Kali as the normal kali user; Nmap's SYN scan and OS detection need root, so the
# script asks for sudo once, before anything is sent. Scans 192.168.56.30 only, with the same
# command as the milestone 1 test (2026-11-23), so the two runs can be compared:
#   nmap -sS -sV -O -T4 -n 192.168.56.30   (1,000 most common TCP ports, service versions, OS guess)
#
# Before scanning, four guards must pass, or nothing is sent:
#   1. this machine is Kali
#   2. Kali's clock is synced to the lab time server (needed for time-to-detect)
#   3. Kali's NAT adapter (eth0) has no link, so no traffic can leave the lab
#   4. 192.168.56.30 answers with aegis-victim's MAC address (ARP)
# All times are printed in UTC with milliseconds. Nmap's report is kept in ~/scenario2-nmap.txt.

set -uo pipefail

TARGET="192.168.56.30"
TARGET_MAC="08:00:27:63:54:bf"
REPORT="$HOME/scenario2-nmap.txt"
utc() { date -u +%Y-%m-%dT%H:%M:%S.%3NZ; }

# Guard 1: only on Kali.
[ "$(hostname)" = "kali" ] || { echo "STOP: this is $(hostname), not kali"; exit 1; }

# Guard 2: clock synced.
[ "$(timedatectl show -p NTPSynchronized --value)" = "yes" ] \
  || { echo "STOP: Kali's clock isn't synced yet. Wait a minute and run again."; exit 1; }

# Guard 3: NAT link down (a missing or unreadable carrier file counts as down).
carrier="$(cat /sys/class/net/eth0/carrier 2>/dev/null || echo 0)"
[ "$carrier" = "0" ] || { echo "STOP: eth0 (NAT) still has a link. Unplug it first."; exit 1; }

# Guard 4: the target is aegis-victim at layer 2.
ping -c 1 -W 1 "$TARGET" >/dev/null 2>&1 || true
ip neigh show "$TARGET" | grep -qi "lladdr $TARGET_MAC" \
  || { echo "STOP: $TARGET doesn't answer with $TARGET_MAC"; ip neigh show "$TARGET"; exit 1; }

echo "Guards passed: kali, clock synced, NAT link down, $TARGET is $TARGET_MAC"

# Ask for the sudo password now, so typing it doesn't delay or blur the start time.
sudo -v || { echo "STOP: sudo refused"; exit 1; }

echo "SCAN START (UTC): $(utc)"
# -sS: SYN scan; -sV: service versions on open ports; -O: OS guess; -T4: Nmap's "aggressive" timing;
# -n: no DNS lookups (nothing leaves the lab); -oN: keep the normal report.
sudo nmap -sS -sV -O -T4 -n "$TARGET" -oN "$REPORT"
rc=$?
echo "SCAN END   (UTC): $(utc)   nmap exit code: $rc"
