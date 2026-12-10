#!/bin/bash
# test-persistence-detections.sh - make each persistence change once on aegis-victim, then undo it.
#
# Mini SOC, milestone 7 step 0 (2026-12-10). Each change should raise a Wazuh alert of
# level 10-12 (rules 100300-100313 in wazuh/manager/rules/minisoc_persistence_rules.xml),
# which the IRIS integration turns into a DFIR-IRIS alert. Re-run it whenever the rules
# or the agent's file monitoring change.
#
# Nothing here gives real access: the test account has no password, the sudoers and cron
# files hold only a comment, the unit file is never enabled, and the key line isn't a key.
# Whatever happens, the undo part runs at the end (trap on EXIT).
#
# Run:  sudo bash test-persistence-detections.sh

set -euo pipefail

[[ "$(hostname)" == "aegis-victim" ]] || { echo "STOP: this is $(hostname), not aegis-victim"; exit 1; }
[[ $EUID -eq 0 ]] || { echo "STOP: run it with sudo"; exit 1; }

U=mst-test
PAUSE=8          # seconds between changes, so each alert stands on its own
step() { echo "$(date -u +%T) UTC  $*"; }

if getent passwd "$U" >/dev/null; then echo "STOP: $U already exists (an earlier run didn't finish?)"; exit 1; fi

undo() {
    echo "== Undo"
    step "remove /etc/sudoers.d/$U          (expect 100310)"; rm -f "/etc/sudoers.d/$U"; sleep "$PAUSE"
    step "remove /etc/cron.d/$U             (expect 100312)"; rm -f "/etc/cron.d/$U"; sleep "$PAUSE"
    step "remove $U's crontab               (expect 100312)"; crontab -r -u "$U" 2>/dev/null || true; sleep "$PAUSE"
    step "remove /etc/systemd/system/$U.service (expect 100313)"; rm -f "/etc/systemd/system/$U.service"; sleep "$PAUSE"
    if getent passwd "$U" >/dev/null; then
        step "delete $U with its home         (expect 100301, and 100311 for its key file)"
        pkill -KILL -u "$U" || true
        userdel -r "$U" 2>&1 | grep -v 'mail spool' || true
    fi
    visudo -c >/dev/null && echo "sudoers still valid"
    step "finished"
}
trap undo EXIT

echo "== Make the changes"
step "create account $U                (expect 100300)"
useradd -m -s /bin/bash "$U"; getent passwd "$U"; sleep "$PAUSE"

step "usermod -aG sudo $U              (expect 100302)"
usermod -aG sudo "$U"; sleep "$PAUSE"

step "gpasswd -a $U lxd                (expect 100303)"
gpasswd -a "$U" lxd; sleep "$PAUSE"

step "authorized_keys for $U           (expect 100311)"
install -d -m 700 -o "$U" -g "$U" "/home/$U/.ssh"
printf 'ssh-ed25519 MINISOC-TEST-NOT-A-KEY mst-test@lab\n' | install -m 600 -o "$U" -g "$U" /dev/stdin "/home/$U/.ssh/authorized_keys"
sleep "$PAUSE"

step "/etc/sudoers.d/$U, comment only  (expect 100310)"
printf '# Mini SOC detection test: no rule\n' | install -m 440 -o root -g root /dev/stdin "/etc/sudoers.d/$U"
visudo -c >/dev/null && echo "sudoers still valid"; sleep "$PAUSE"

step "/etc/cron.d/$U, comment only     (expect 100312)"
printf '# Mini SOC detection test: no job\n' | install -m 644 -o root -g root /dev/stdin "/etc/cron.d/$U"; sleep "$PAUSE"

step "crontab for $U, comment only     (expect 100312)"
printf '# Mini SOC detection test: no job\n' | crontab -u "$U" -; sleep "$PAUSE"

step "/etc/systemd/system/$U.service, never enabled (expect 100313)"
printf '[Unit]\nDescription=Mini SOC detection test (never enabled)\n' | install -m 644 -o root -g root /dev/stdin "/etc/systemd/system/$U.service"
sleep "$PAUSE"
