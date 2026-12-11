#!/usr/bin/env bash
# Mini SOC, scenario 3: download the EICAR test file on aegis-victim from Kali (lab only).
#
# Runs on aegis-victim as labadmin (no sudo). It plays a user who downloads a file from a web
# server: curl fetches http://192.168.56.40:8080/eicar.com into ~/Downloads, which Wazuh watches
# in real time. Kali must be serving it (serve-eicar.sh). The file is only stored, never run.
#
# Before downloading, five guards must pass, or nothing is sent:
#   1. this machine is aegis-victim
#   2. its clock is synced to the lab time server
#   3. every network adapter except lo and the lab adapter (enp0s8) has no link (NAT unplugged)
#   4. 192.168.56.40 answers with Kali's MAC address (ARP, after one ping)
#   5. ~/Downloads exists and holds no eicar.com yet
# Start and end times are in UTC with milliseconds.

set -uo pipefail

SERVER="192.168.56.40"
SERVER_MAC="08:00:27:12:e0:84"
URL="http://$SERVER:8080/eicar.com"
DEST_DIR="$HOME/Downloads"
DEST="$DEST_DIR/eicar.com"
EICAR_SHA256="275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
utc() { date -u +%Y-%m-%dT%H:%M:%S.%3NZ; }

# Guard 1: only on the victim.
[ "$(hostname)" = "aegis-victim" ] || { echo "STOP: this is $(hostname), not aegis-victim"; exit 1; }

# Guard 2: clock synced.
[ "$(timedatectl show -p NTPSynchronized --value)" = "yes" ] \
  || { echo "STOP: the clock isn't synced yet. Wait a minute and run again."; exit 1; }

# Guard 3: no link on any adapter but lo and enp0s8 (a missing or unreadable carrier file counts as down).
for dev in /sys/class/net/*; do
  name="$(basename "$dev")"
  case "$name" in lo|enp0s8) continue ;; esac
  carrier="$(cat "$dev/carrier" 2>/dev/null || echo 0)"
  [ "$carrier" = "0" ] || { echo "STOP: $name still has a link (NAT). Unplug it first."; exit 1; }
done

# Guard 4: the server is Kali at layer 2.
ping -c 1 -W 1 "$SERVER" >/dev/null 2>&1 || true
ip neigh show "$SERVER" | grep -qi "lladdr $SERVER_MAC" \
  || { echo "STOP: $SERVER doesn't answer with $SERVER_MAC"; ip neigh show "$SERVER"; exit 1; }

# Guard 5: the watched folder is ready and the file isn't there from an earlier run.
[ -d "$DEST_DIR" ] || { echo "STOP: $DEST_DIR doesn't exist (it's created in the file monitoring step)"; exit 1; }
[ ! -e "$DEST" ] || { echo "STOP: $DEST already exists"; exit 1; }

echo "Guards passed: aegis-victim, clock synced, NAT link down, $SERVER is $SERVER_MAC, $DEST_DIR ready"

echo "DOWNLOAD START (UTC): $(utc)"
# -sS: quiet but show errors; --max-time: give up after 20 s; curl's default User-Agent is kept on purpose.
curl -sS --max-time 20 -o "$DEST" "$URL"
rc=$?
echo "DOWNLOAD END   (UTC): $(utc)   curl exit code: $rc"

if [ "$rc" -eq 0 ] && [ -f "$DEST" ]; then
  got="$(sha256sum "$DEST" | cut -d' ' -f1)"
  if [ "$got" = "$EICAR_SHA256" ]; then
    echo "Saved $DEST: $(stat -c %s "$DEST") bytes, SHA-256 matches EICAR (${got:0:8}...${got: -6})"
  else
    echo "WARNING: $DEST has SHA-256 $got, not EICAR's"
  fi
fi
