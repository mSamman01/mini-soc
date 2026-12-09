#!/bin/bash
# remove-aegis-leftovers.sh - remove what the Aegis project left on aegis-victim.
#
# Mini SOC milestone 6, IRIS case #2 (decided by the user on 2026-12-09).
# Found in the investigation (docs/status.md, entries 6.43-6.46):
#   - svc_backup   local account with a password and sudo rights (the Aegis test target)
#   - aegis-exec   key-only account whose SSH key runs /usr/local/sbin/aegis-gate as root
#   - /etc/sudoers.d/aegis-gate, /usr/local/sbin/aegis-gate
#   - /home/labadmin/{setup-lab.sh,aegis-gate,aegis_lab.pub}  (setup files)
# All were last used on 2026-11-19. Copies and hashes are already in the case.
#
# What it does, in order:
#   1. Refuses to run anywhere but aegis-victim, or without root.
#   2. Shows the state before.
#   3. Packs everything it is about to remove into one root-only archive in /root.
#   4. Removes the sudo rule first (so no privileged path stays open while it works),
#      and checks that sudo's configuration is still valid.
#   5. Ends any process of the two accounts, then deletes both accounts with their homes.
#   6. Deletes the gate script and the setup files.
#   7. Drops the gate's own firewall table if it exists (it normally doesn't survive a reboot).
#   8. Shows the state after.
# /var/log/aegis-gate.log is kept on purpose: it is a record, not a way in.
#
# Run:   sudo bash remove-aegis-leftovers.sh
# Undo:  restore the snapshot m6-evidence-2026-12-09 (taken before any change).

set -euo pipefail

[[ "$(hostname)" == "aegis-victim" ]] || { echo "STOP: this is $(hostname), not aegis-victim"; exit 1; }
[[ $EUID -eq 0 ]] || { echo "STOP: run it with sudo"; exit 1; }

USERS="svc_backup aegis-exec"
FILES="/etc/sudoers.d/aegis-gate /usr/local/sbin/aegis-gate /var/log/aegis-gate.log
       /home/labadmin/setup-lab.sh /home/labadmin/aegis-gate /home/labadmin/aegis_lab.pub"
ARCHIVE="/root/aegis-leftovers-$(date -u +%Y-%m-%d).tar.gz"

echo "== Before ($(date -u '+%F %T') UTC)"
for u in $USERS; do getent passwd "$u" || echo "$u: no such user"; done
getent group sudo
for f in $FILES; do [[ -e "$f" ]] && sha256sum "$f" || echo "missing: $f"; done
nft list table inet aegis >/dev/null 2>&1 && echo "nft table inet aegis: present" || echo "nft table inet aegis: absent"

echo "== 1. Archive"
to_pack=()
for u in $USERS; do [[ -d "/home/$u" ]] && to_pack+=("/home/$u"); done
for f in $FILES; do [[ -e "$f" ]] && to_pack+=("$f"); done
( umask 077; tar -czf "$ARCHIVE" "${to_pack[@]}" 2>/dev/null )
chmod 600 "$ARCHIVE"
echo "files in archive: $(tar -tzf "$ARCHIVE" | wc -l)"
sha256sum "$ARCHIVE"

echo "== 2. Sudo rule"
rm -f /etc/sudoers.d/aegis-gate
visudo -c

echo "== 3. Accounts"
for u in $USERS; do
    if getent passwd "$u" >/dev/null; then
        pkill -KILL -u "$u" || true
        sleep 1
        userdel -r "$u"          # a "mail spool ... not found" warning is harmless
        echo "deleted: $u"
    fi
done

echo "== 4. Gate and setup files"
rm -f /usr/local/sbin/aegis-gate /home/labadmin/setup-lab.sh /home/labadmin/aegis-gate /home/labadmin/aegis_lab.pub

echo "== 5. Firewall table"
if nft list table inet aegis >/dev/null 2>&1; then nft delete table inet aegis; echo "nft table inet aegis deleted"; else echo "nothing to do"; fi

echo "== After ($(date -u '+%F %T') UTC)"
for u in $USERS; do getent passwd "$u" || echo "$u: gone"; done
for g in $USERS; do getent group "$g" || echo "group $g: gone"; done
getent group sudo
ls -l /etc/sudoers.d/
for f in $FILES; do [[ -e "$f" ]] && echo "still there: $f" || echo "removed: $f"; done
echo "(/var/log/aegis-gate.log is meant to stay.)"
