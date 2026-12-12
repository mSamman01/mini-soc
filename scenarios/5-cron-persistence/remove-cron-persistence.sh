#!/usr/bin/env bash
# Mini SOC, scenario 5: remove the planted cron job and the throwaway account 'deploy' (lab only).
#
# Runs on aegis-victim with sudo, AFTER Velociraptor has collected the evidence (collection
# F.DCE99PONK1VFA, 2026-12-12). Playbook pattern (investigate-endpoint-velociraptor.md, step 8):
# guards, state before, archive, remove, state after.
#   - Guards: right host, root, the account exists with the expected UID (so a typo can't delete
#     another account), and the crontab is byte-for-byte the copy Velociraptor collected
#     (SHA-256 below). If it changed since, the script stops: collect again first.
#   - Order: lock the account (no new login), remove the crontab (no new runs), end any process of
#     the account, then delete the account with its home folder.
#   - Archive first: the crontab and the home folder go to /root/deploy-account-<UTC>.tar.gz (600).
# Wazuh will record each step: 100312 (cron file deleted), 2832, 100301 (account deleted) and others.

set -uo pipefail

USER_NAME="deploy"
USER_UID="1001"
CRON_FILE="/var/spool/cron/crontabs/$USER_NAME"
CRON_SHA256="a1be91f5418edfb4f8229af5c80f7f50361ae8915f4a2a3163275a3f81fab133"
ATTACKER_IP="192.168.56.40"
utc() { date -u +%Y-%m-%dT%H:%M:%S.%3NZ; }
stop() { echo "STOP: $*"; exit 1; }

# Guards
[ "$(hostname)" = "aegis-victim" ] || stop "this is $(hostname), not aegis-victim"
[ "$(id -u)" -eq 0 ] || stop "run it with sudo"
id "$USER_NAME" >/dev/null 2>&1 || stop "there is no account '$USER_NAME'"
[ "$(id -u "$USER_NAME")" = "$USER_UID" ] || stop "'$USER_NAME' has UID $(id -u "$USER_NAME"), expected $USER_UID"
[ -f "$CRON_FILE" ] || stop "$CRON_FILE doesn't exist"
echo "$CRON_SHA256  $CRON_FILE" | sha256sum -c --quiet - \
  || stop "$CRON_FILE differs from the collected copy: collect it again before removing anything"
echo "Guards passed: aegis-victim, root, $USER_NAME has UID $USER_UID, crontab matches the collected copy"

echo
echo "== STATE BEFORE ($(utc))"
getent passwd "$USER_NAME"
passwd -S "$USER_NAME"
ls -l "$CRON_FILE"
echo "crontab of $USER_NAME:"; crontab -l -u "$USER_NAME" | sed 's/^/  /'
echo "processes of $USER_NAME:"; pgrep -a -u "$USER_NAME" | sed 's/^/  /' || echo "  none"
echo "login sessions of $USER_NAME:"; loginctl list-sessions --no-legend | grep -w "$USER_NAME" | sed 's/^/  /' || echo "  none"
echo "cron runs of $USER_NAME in syslog: $(cat /var/log/syslog.1 /var/log/syslog 2>/dev/null | grep -a -c "($USER_NAME) CMD")"
echo "firewall rules for $ATTACKER_IP:"; iptables -S | grep -F "$ATTACKER_IP" | sed 's/^/  /' || echo "  none"

echo
echo "== ARCHIVE ($(utc))"
archive="/root/deploy-account-$(date -u +%Y%m%dT%H%M%SZ).tar.gz"
( umask 077 && tar -czf "$archive" -C / "${CRON_FILE#/}" "home/$USER_NAME" ) || stop "archive failed: nothing removed"
ls -l "$archive"; sha256sum "$archive"

echo
echo "== REMOVE"
usermod -L -e 1 "$USER_NAME" && echo "$(utc) account locked and expired"
crontab -r -u "$USER_NAME" && echo "$(utc) crontab removed"
if pgrep -u "$USER_NAME" >/dev/null; then pkill -KILL -u "$USER_NAME"; sleep 1; echo "$(utc) processes of $USER_NAME ended"; fi
userdel -r "$USER_NAME" 2>&1 | grep -v 'mail spool' ; echo "$(utc) userdel -r $USER_NAME finished"

echo
echo "== STATE AFTER ($(utc))"
id "$USER_NAME" >/dev/null 2>&1 && echo "  account STILL EXISTS" || echo "  account $USER_NAME: gone"
getent group "$USER_NAME" >/dev/null && echo "  group STILL EXISTS" || echo "  group $USER_NAME: gone"
[ -e "$CRON_FILE" ] && echo "  crontab STILL EXISTS" || echo "  $CRON_FILE: gone"
[ -e "/home/$USER_NAME" ] && echo "  home STILL EXISTS" || echo "  /home/$USER_NAME: gone"
pgrep -u "$USER_UID" >/dev/null && echo "  processes of UID $USER_UID STILL RUNNING" || echo "  no process of UID $USER_UID"
echo "firewall rules for $ATTACKER_IP:"; iptables -S | grep -F "$ATTACKER_IP" | sed 's/^/  /' || echo "  none"
echo "Done (UTC): $(utc)"
