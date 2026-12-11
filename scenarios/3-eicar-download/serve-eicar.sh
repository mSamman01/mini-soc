#!/usr/bin/env bash
# Mini SOC, scenario 3: serve the EICAR test file from Kali to aegis-victim (lab only).
#
# Runs on Kali as the normal kali user (port 8080 needs no root). It builds the EICAR anti-virus
# test file from base64, checks its SHA-256, and serves only that file over HTTP on
# 192.168.56.40:8080 for 10 minutes (Ctrl+C stops it sooner).
#   - EICAR is 68 bytes of harmless text that every antivirus product reports on purpose, so it
#     stands in for malware. Nothing ever runs it.
#   - The script holds only the base64 form, so Windows Defender on the laptop doesn't flag the repo.
#   - Kali (192.168.56.40) is on the MISP list (test event 438), so this is also "a file from a
#     known-bad host": the planned scenario 4 (connection to a MISP-listed IP) is merged into this one.
#
# Before serving, four guards must pass, or nothing starts:
#   1. this machine is Kali
#   2. Kali's clock is synced to the lab time server
#   3. Kali's NAT adapter (eth0) has no link, so nothing can leave the lab
#   4. the lab address 192.168.56.40 is on eth1 (the server listens on that address only)
# Each request is printed by the web server; start and end times are in UTC with milliseconds.

set -uo pipefail

LAB_IP="192.168.56.40"
PORT="8080"
SERVE_SECONDS=600
DIR="$HOME/scenario3/www"
FILE="eicar.com"
EICAR_B64="WDVPIVAlQEFQWzRcUFpYNTQoUF4pN0NDKTd9JEVJQ0FSLVNUQU5EQVJELUFOVElWSVJVUy1URVNULUZJTEUhJEgrSCo="
EICAR_SHA256="275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
utc() { date -u +%Y-%m-%dT%H:%M:%S.%3NZ; }

# Guard 1: only on Kali.
[ "$(hostname)" = "kali" ] || { echo "STOP: this is $(hostname), not kali"; exit 1; }

# Guard 2: clock synced.
[ "$(timedatectl show -p NTPSynchronized --value)" = "yes" ] \
  || { echo "STOP: Kali's clock isn't synced yet. Wait a minute and run again."; exit 1; }

# Guard 3: NAT link down (a missing or unreadable carrier file counts as down).
carrier="$(cat /sys/class/net/eth0/carrier 2>/dev/null || echo 0)"
[ "$carrier" = "0" ] || { echo "STOP: eth0 (NAT) still has a link. Unplug it first."; exit 1; }

# Guard 4: the lab address is in place.
ip -4 addr show eth1 | grep -q "inet $LAB_IP/" || { echo "STOP: $LAB_IP isn't on eth1"; exit 1; }

# A fresh folder that holds only the test file, so nothing else can be listed or fetched.
rm -rf -- "$DIR" && mkdir -p -- "$DIR" || { echo "STOP: can't prepare $DIR"; exit 1; }
printf '%s' "$EICAR_B64" | base64 -d > "$DIR/$FILE"
echo "$EICAR_SHA256  $DIR/$FILE" | sha256sum -c --quiet \
  || { echo "STOP: the built file isn't EICAR (hash mismatch)"; exit 1; }

echo "Guards passed: kali, clock synced, NAT link down, $LAB_IP on eth1"
echo "Serving $FILE ($(stat -c %s "$DIR/$FILE") bytes, SHA-256 ${EICAR_SHA256:0:8}...${EICAR_SHA256: -6}) on http://$LAB_IP:$PORT/ for $SERVE_SECONDS s"
echo "SERVER START (UTC): $(utc)"
# -u: print each request at once. --bind: the lab address only. --directory: only the test file's folder.
timeout --foreground "$SERVE_SECONDS" python3 -u -m http.server "$PORT" --bind "$LAB_IP" --directory "$DIR"
echo "SERVER END   (UTC): $(utc)"
