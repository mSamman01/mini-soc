# Incident 2026-11-28: Kali's clock wasn't syncing (resolved)

_Severity: low (lab only). Effect: Kali's own timestamps were about 9 s slow. Wazuh's timeline and the time-to-detect figures were not affected, because they use the Wazuh and victim clocks._

## Detection

During the milestone 2 real-traffic test, Kali's web-server log stamped the victim's request at 00:17:33 UTC. The victim printed 00:17:42 UTC just *before* sending that request, so one of the two clocks was wrong.

| Check | Result |
|---|---|
| `timedatectl` on Kali | `System clock synchronized: no`, `NTP service: inactive` |
| `timedatectl timesync-status` on the victim | Server 192.168.56.105, offset −17 ms |
| `sudo chronyc clients` on Wazuh (the lab's NTP server) | .30 listed, **.40 missing** |
| `w32tm /stripchart /computer:192.168.56.105` on the laptop | 0.1 s off, so the laptop wasn't the cause |

## Investigation

1. Kali's lab NTP configuration from 2026-11-24 was still in place: `/etc/systemd/timesyncd.conf.d/minisoc.conf` with `NTP=192.168.56.105`. `systemd-timesyncd` was installed and `enabled`, but `inactive`, and it had written **no log lines at all** this boot.
2. Its only start conditions (`CAP_SYS_TIME`, `!container`) were met, so it hadn't been skipped by a condition.
3. `virtualbox-guest-utils.service` (the VirtualBox Guest Additions, which run VBoxService) was running. Its unit declares **`Conflicts=systemd-timesyncd.service`**.

## Cause

Because of that conflict, systemd drops timesyncd from every boot without logging anything. VBoxService's own time sync, which follows the laptop's clock, didn't keep Kali right under Hyper-V: the first NTP sync after the fix measured **+8.85 s**.

This also explains why the 2026-11-24 fix seemed to work: starting timesyncd by hand that day stopped guest-utils (the conflict works both ways). It kept working until Kali's next reboot, when guest-utils started first again.

## Fix

```bash
sudo systemctl mask --now virtualbox-guest-utils
sudo systemctl enable --now systemd-timesyncd
```

Masking stops guest-utils from ever starting. The trade-off: no VirtualBox shared folders or guest properties on Kali, which the lab doesn't use (Kali runs headless and is used over SSH).

**Undo:** `sudo systemctl unmask virtualbox-guest-utils && sudo systemctl start virtualbox-guest-utils` (this stops timesyncd again).

## Verification

- **After a reboot**, because a reboot is what broke the earlier fix: guest-utils `inactive`, timesyncd `active`, first sync to 192.168.56.105 about 2 minutes after boot (offset −150 ms), `System clock synchronized: yes`.
- `chronyc clients` on Wazuh lists 192.168.56.40 again.
- In the live re-test at 00:59:18 UTC, Kali and the victim logged the **same second**.
- Kept with the powered-off snapshot `lab-ready-2026-11-28`. The older `lab-ready-2026-11-23` predates the NTP fixes, so restoring it brings the problem back.

## Lessons

- `enabled` doesn't mean a service runs. Check `is-active` and its log.
- Verify a fix across a reboot, especially when the original problem appears after one.
- Clock offsets show up first as events in the "wrong" order between two machines. That's worth chasing as soon as it's noticed.
