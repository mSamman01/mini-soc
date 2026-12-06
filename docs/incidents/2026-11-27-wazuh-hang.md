# Incident 2026-11-27: Wazuh-SOC hung at startup (resolved by reset)

_Severity: medium for the lab: the SIEM was unreachable for about 30 minutes. No events were lost; agents buffer events while the manager is unreachable._

## Detection

About 30 minutes after the lab was started, SSH and ping to 192.168.56.105 timed out. soc-tools (192.168.56.20) answered normally, so the host-only network itself was fine.

## Triage

- VirtualBox showed Wazuh-SOC as `running`, with its lab network cable connected.
- A console screenshot (`VBoxManage controlvm "Wazuh-SOC" screenshotpng …`) showed a normal `wazuh-manager login:` prompt, so the boot had completed.
- The console didn't respond to the keyboard, and the VM's process used 0.0 s of CPU in 10 s.
- VirtualBox's log (`VBox.log`) had no crash, triple fault or Hyper-V error.
- Later, VirtualBox reported the VM as `Paused`. Its log records the pause but not what triggered it (still unknown). The laptop's C: drive had 80.8 GB free, so a full host disk wasn't the cause.

## Recovery

`VBoxManage controlvm "Wazuh-SOC" resume`, then `controlvm "Wazuh-SOC" reset`. About 5 minutes later all four services (`wazuh-indexer`, `wazuh-manager`, `wazuh-dashboard`, `chrony`) were `active`, the disk checks at boot were normal, and agents 001 and 003 were `Active` again (002 was powered off).

## Likely cause

CPU starvation under VirtualBox's Hyper-V path (the laptop keeps Memory Integrity on, so VirtualBox can't use VT-x directly) while two VMs were starting at once. The hung boot's journal stops at 22:51:43 UTC, about 2 minutes after the Wazuh dashboard started, with kernel warnings that the disk driver (`ata_sff_pio_task`, `ata_scsi_deferred_qc_work`), the network driver (`e1000_watchdog`) and memory housekeeping (`vmstat_shepherd`, `drain_vmap_area_work`) were "hogging CPU". soc-tools was booting and starting MISP at the same time.

**Not a cause:** the `RDMSR 00000641/0000064d/00000619 … VERR_CPUM_RAISE_GP_0` lines in VBox.log are Linux probing power-measurement (RAPL) registers right after the reset. They're harmless.

## Changes

- **Staggered starts:** Wazuh starts alone; the next VM starts only once all four of its services report `active`.
- **A routine for a VM that doesn't answer:** check its state (resume if paused), take a console screenshot, measure its CPU use, read VBox.log, and only then reset. After a reset, check the services, the disk-check lines and the last lines of the hung boot (`journalctl -b -1 -n 15`).

No recurrence on 2026-11-27, 2026-11-28 or 2026-11-29 (staggered starts each time).

## If it happens again

Treat it as a pattern. Options that keep Memory Integrity on: give Wazuh-SOC 2 vCPUs instead of 4; check its storage controller (the `ata_sff_pio_task` warning suggests an IDE controller in slow PIO mode, possibly for an empty optical drive); change its paravirtualization provider.

## Recurrence 2026-12-06 (during milestone 4.8)

- **Setup:** Wazuh-SOC (4096 MB, 4 vCPUs) booted 17:06 UTC and ran well for 50 minutes: 0 soft lockups and 0 watchdog kills at 17:15, both integrations switched on at 17:39, live alert at 17:43. soc-tools was shut down cleanly at 17:54:27. Then aegis-victim got a powered-off snapshot and was started headless (about 17:55), its NAT card unplugged, and `192.168.56.30` confirmed at layer 2 (MAC `08-00-27-63-54-BF`). Laptop RAM free: 2.87 GB.
- **What happened:** `VBox.log` of Wazuh-SOC: `00:50:17.324913 VMMDev: vmmDevHeartbeatFlatlinedTimer: Guest seems to be unresponsive. Last heartbeat received 4 seconds ago` = **17:56:24 UTC, about a minute after aegis-victim started**. Nothing logged after it: no pause, no error. (One earlier pause and resume at 17:16:54, lasting 1.4 s, is the moment the user opened the console window.)
- **Triage (18:00 UTC, the routine above):** `VMState="running"`; SSH to .105:22 fails; the console screenshot shows a normal `wazuh-manager login:` prompt with no kernel messages; **its VBoxHeadless processes used 10.0 CPU-seconds in 10 s, i.e. one virtual CPU spinning at 100 %** (on 11-27 the process used 0.0 s: a different signature).
- **Recovery:** the user had to stop for the day. aegis-victim (no attack run) was shut down cleanly; Wazuh-SOC got an ACPI shutdown request and, if still running after 90 s, a power-off → it didn't answer the ACPI request and was **powered off at 18:03:52 UTC** (VBox.log: `RUNNING` → `POWERING_OFF`, no guest shutdown). No snapshot of the hung state.
- **Pattern now:** both hangs happened while a second VM was starting next to a running Wazuh-SOC (11-27: two VMs starting; 12-06: aegis-victim starting). On 12-06 soc-tools had started next to Wazuh-SOC at 17:19 without trouble, so it isn't every time.
- **Next session, before anything else:** boot Wazuh-SOC alone; check the four services, `fsck`/disk lines, `sudo journalctl -b -1 -n 40` (the last lines of the hung boot) and `journalctl -b -1 | grep -i 'soft lockup\|watchdog\|rcu'`; then decide among the options above (2 vCPUs instead of 4, the IDE/optical controller, the watchdog drop-ins used on soc-tools). Until then: **never start a VM while Wazuh-SOC is running without watching it**, and prefer starting the victim and Kali *before* Wazuh-SOC is under load.

## Root cause found 2026-12-06 (22:30–22:45 UTC): a kernel panic, not a slowdown

- **After the power-off:** Wazuh-SOC booted alone at 22:27:55 UTC. All four services `active`; `/boot` (`sda2`) replayed its journal and was `clean`; the root volume (`dm-0`) mounted read-write with 0 `EXT4-fs error` lines; both integrations switched on at 22:28:28; alerts written; 0 soft lockups and 0 watchdog kills in the first 6 minutes. Laptop RAM free: 3.78 GB.
- **The hung boot's journal:** 0 soft lockups, 0 RCU stalls, 0 blocked tasks. Its last line is the routine 17:55:01 stats job, and nothing comes after it. The 2 "watchdog" lines are harmless messages from 17:13:13: no perf NMI watchdog (VirtualBox gives the guest no performance counters), and a clocksource check skipped after a 415 s clock jump, the same moment VBox.log shows `TM: Giving up catch-up attempt at a 415 138 722 928 ns lag` (00:07:06 into the run).
- **The evidence is VirtualBox's register dump at power-off** (`VBox.log.1`, 00:57:45). The addresses were turned into function names with this boot's `/proc/kallsyms`: same kernel (`6.8.0-151-generic`), shift worked out from `LSTAR` = `entry_SYSCALL_64` = `0xffffffffbcc00080`, self-check passed (the SYSENTER address decodes to `entry_SYSENTER_compat+0x0`).

| vCPU | Instruction | Interrupts | Meaning |
|---|---|---|---|
| 0, 1, 3 | `0xffffffffbb86b931` = `stop_this_cpu+0x71` | off | Halted for good by a panic on another CPU |
| 2 | `0xffffffffbc9efcce` = `delay_tsc+0x3e` | on | The endless `mdelay()` loop at the end of `panic()`: `rax − rdi = rdx` = 1,802,388 TSC cycles |

- **Where vCPU 2 panicked:** its stack pointer is 0x9dd8 bytes into its `cpu_entry_area`, which is the **double-fault stack**. Its last page-fault address (`cr2` = GDT + 0xff8) is 8 bytes below its kernel-entry stack, in the read-only GDT page the kernel places there as that stack's guard page. So the most likely chain is: the kernel-entry stack overflowed → page fault on the guard page → double fault → panic.
- **This explains every symptom:** one vCPU at 100 % (the delay loop), no journal lines (nothing is written after a panic), and a console still showing the login prompt (the framebuffer console is redrawn by background work that never runs after a panic, so the panic message never reached the screen). With Ubuntu's default `kernel.panic = 0` the VM would have stayed like that forever.
- **Likely cause (still a hypothesis until a panic message is captured):** an entry-stack overflow in a stock Ubuntu kernel points at the virtualization layer (VirtualBox's Hyper-V/NEM path delivering an interrupt or fault at a bad moment) rather than at Wazuh. Both hangs began soon after another VM started.
- **11-27 is not proven to be the same:** that VM used 0 % CPU and was later `Paused`, and its VBox.log has rotated away.
- **Lesson:** a console showing a login prompt doesn't prove the kernel is alive. Read the register dump in VBox.log first.
- **Plan:** (1) `kernel.panic = 10`, so Wazuh-SOC reboots itself 10 s after a panic instead of staying dead ([wazuh/manager/sysctl](../../wazuh/manager/sysctl/90-minisoc-panic.conf)); (2) a virtual serial port that writes kernel messages to a file on the laptop, so the next panic message is kept; (3) a powered-off snapshot. Going from 4 to 2 vCPUs stays the next option if it panics again.
- **Done the same evening (UTC 12-06):** `kernel.panic = 10` live and persistent; kernel line `console=ttyS0,115200n8 console=tty0`; COM1 → `C:\Users\misse\VirtualBox VMs\Wazuh-SOC\Logs\serial-console.log`; snapshot `shuffle-live-panic-fix-2026-12-06`; first boot checked (540 lines of kernel messages in the file). **New rule:** after a hang that needs a power-off, copy `serial-console.log` before starting the VM again (VirtualBox may start the file over at power-on).
- **Noticed in the serial log:** `vmwgfx … [drm] *ERROR* vmwgfx seems to be running on an unsupported hypervisor … This configuration is likely broken`. The VMSVGA graphics driver doesn't officially support VirtualBox's Hyper-V path. Not linked to the panic so far, but it explains why the panic text never reached the screen (its console is redrawn by deferred work). Switching the graphics controller is a candidate change if the serial log ever points at graphics.
- **Crash drill passed (22:55:44 UTC):** a deliberate panic (`sysrq` `c`) was written to `serial-console.log` with its call trace, and the VM rebooted itself 10 s later (login prompt about 28 s after the panic). A guest reboot keeps the file; only a VM power-on may start it over.
- **Open observation (23:06 UTC):** since the serial-port boot, VBox.log logs `TM: Giving up catch-up` (60 s lag) about every 2 minutes, from 22:53, before the victim started. Earlier Wazuh-SOC runs had 0 or 1. The guest doesn't notice it (clock within 33 µs, timers on time, no lockups) and the serial port is idle (no interrupts). Next cheap test if it persists: one run with the serial port detached (`--uart1 off`) to compare, and measure the `VBoxHeadless` process's CPU time.
- **The stalls hit both VMs at the same moments (23:20–23:24 UTC):** Wazuh-SOC gave up catch-up at 23:20:41, 23:22:19, 23:23:58; soc-tools (no serial port) at 23:22:02 and 23:23:18, and its soft lockups (30 s at 23:21:09, 28 s at 23:22:40) began within seconds of Wazuh-SOC's give-ups. So the cause is on the host side (VirtualBox's Hyper-V/NEM path on Windows), not Wazuh-SOC's serial port. It switched on between 22:27–22:50 (0 give-ups) and 22:53 (every 1.5–2 minutes since).
