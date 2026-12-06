# Incident 2026-12-02: soc-tools stalled for 24 minutes at boot (second CPU-starvation event)

_Severity: low for the lab: soc-tools was unusable for about 35 minutes. No data was lost._

## Detection

soc-tools was started alone at about 01:25 Riyadh (22:25 UTC), after raising its RAM from 2.5 to 4.5 GB for milestone 4. About 25 minutes later its console showed systemd's **emergency mode** prompt.

## Triage

- **The guest's journal** has nothing between 22:26:55 and 22:51:27 UTC. Then the kernel reported `rcu_preempt kthread starved for 1099520 jiffies` and `task udev-worker blocked for more than 1099 seconds`. udev's workers were killed, and systemd gave up with `Timed out waiting for device /dev/disk/by-uuid/eda699c8-…`, which is `/boot` (`/dev/sda2`, ext4). Because `/boot` is listed in `/etc/fstab`, that timeout dropped the boot into emergency mode.
- **No unit had failed** (`systemctl --failed`: 0). The `/boot` partition was present, with the same UUID as in `/etc/fstab`.
- **VirtualBox's log** (`VBox.log`) records `TM: Giving up catch-up attempt at a 1 468 722 205 266 ns lag` 25 minutes after the start: the VM's virtual clock was 1,469 s behind, because its virtual CPUs hadn't been run. VirtualBox didn't pause or suspend the VM in that window, and logged no crash or error.
- **The laptop didn't sleep:** no Kernel-Power 42/506/507 or Power-Troubleshooter 1 events after 01:00.
- **The stall ended at about 01:50**, around when the user came back to the laptop.

## Recovery

From the maintenance shell: read-only checks, then `systemctl reboot` with the laptop awake. One minute later SSH answered and `systemctl is-system-running` reported `running`.

## Likely cause

The host didn't schedule the VM's virtual CPUs for 24.5 minutes on VirtualBox's Hyper-V path (Memory Integrity stays on, so VirtualBox can't use VT-x directly). This is the second time after [2026-11-27](2026-11-27-wazuh-hang.md): both at boot, both with 4 vCPUs. That this stall ended when the user returned suggests Windows' power management for an idle laptop may be involved; that's not proven.

**Not a cause:** the `vmwgfx … unsupported hypervisor` lines (the virtual graphics card under Hyper-V), and `ata1.00: Read log 0x00 page 0x00 failed` (a harmless probe of the virtual SATA disk).

## Changes

- **soc-tools goes to 2 vCPUs** at its next planned shutdown (the first option from the 2026-11-27 write-up).
- **Stay at the laptop while a VM boots** (until SSH answers).

## If it happens again

Note when the laptop was left and when it was touched again. Then try, one at a time: turning off Windows power throttling for VirtualBox's VM process (`powercfg /powerthrottling disable /path "C:\Program Files\Oracle\VirtualBox\VBoxHeadless.exe"` in an administrator PowerShell; undo with `powercfg /powerthrottling reset /path …`), and 2 vCPUs for Wazuh-SOC.
