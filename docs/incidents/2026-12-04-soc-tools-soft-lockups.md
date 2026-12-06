# Incident 2026-12-04: soc-tools soft lockups during a session (third CPU-starvation event)

_Severity: low for the lab. The session was cut short; no data is known to be lost. Times in UTC (Riyadh = UTC+3)._

## Detection

soc-tools was booted alone at **22:12:20** (on `shuffle-lab-apps-2026-12-03`, 2 vCPUs, 4.5 GB). Shuffle's backend needed **9 min 15 s** to answer orborus (first `200` at 22:21:35; 6 min 14 s on 12-03), and the load average was 22.8 over 5 minutes at 22:22. At about 22:37, during the hotload build of the new lab app *Enrich Lab* (step 4.6e-2), the VM stopped responding usefully, and its console showed kernel warnings.

## What the console showed

- `watchdog: BUG: soft lockup - CPU#0/1 stuck for 22s … 57s!` (in `swapper/0:0` and several `containerd-shim` processes), **starting at 205 s after boot (about 22:15:45)** and repeating every one to two minutes up to 1500 s (about 22:37:20).
- Twice (355 s and 1270 s): `rcu: rcu_preempt kthread timer wakeup didn't happen for ~60,800 jiffies … Possible timer handling issue … rcu_preempt kthread starved`.

These are the guest kernel noticing that its virtual CPUs and timers weren't run for tens of seconds at a time: the same signature as [2026-12-02](2026-12-02-soc-tools-stall.md), but intermittent instead of one long stall.

## What was different this time

- **2 vCPUs** (the 12-02 change), and the **user was at the laptop** the whole time (in a Discord call). So neither 4 vCPUs nor an idle laptop explains it on its own.
- **Laptop memory was tight:** 1.94 GB free at 22:18 with only soc-tools running (5.65 GB free on 12-03 with the same VM). Largest processes at 22:20: `VBoxHeadless` 4,741 MB, `claude` 686 + 267 MB, `Discord` 595 MB, `vmmem` 542 MB, `dwm` 416 MB, `MsMpEng` 390 MB, `RiotClientServices` 326 MB.
- **Possible trigger to test:** Claude's file access to the repo (the Claude desktop app's own Linux VM, most likely the `vmmem` process) started at about 22:14–22:15, within about a minute of the first soft lockup. VirtualBox runs on the Hyper-V path here (Memory Integrity on), so a second Hyper-V guest starting may compete with it. Not proven: the two earlier events may or may not have overlapped with that VM.

## State at the end of the session

- *Enrich Lab* files were installed in `/opt/shuffle/shuffle-apps/enrich-lab/1.0.0/` (all four hashes OK, root 644) at about 22:34. The hotload (⟳) was pressed at about 22:35; **whether its image build finished is unknown**. An interrupted build can leave an intermediate container and image behind (as with the Yara build on 12-02).
- No workflow ran and no key was used during the session: no purge or secret scan was needed, and **no snapshot was taken** (`shuffle-lab-apps-2026-12-03` stays the clean restore point).
- The user shut the VM down (method recorded in `status.md`).

## Next session, before building anything

1. Read soc-tools' VirtualBox log from this run (`VBox.log.1` once the VM has been started again): look for `TM: Giving up catch-up` and how far the clock lagged.
2. Test the trigger: start soc-tools **before** Claude reads any files, wait for the backend, check `dmesg` for soft lockups, then let Claude read files and check `dmesg` again.
3. Close what isn't needed on the laptop first (Riot Client; Discord if possible), and note free RAM before booting.
4. If lockups still appear: `powercfg /powerthrottling disable /path "C:\Program Files\Oracle\VirtualBox\VBoxHeadless.exe"` in an administrator PowerShell (undo: `powercfg /powerthrottling reset /path …`), from the 12-02 write-up.
5. In the VM: check OpenSearch (`_cluster/health`), any leftover build containers (`docker ps -a`), and whether `frikky/shuffle:enrich-lab_1.0.0` exists; then hotload again and run the image check from step 4.6e-2.

## Follow-up 2026-12-05: cause found and fixed

- **Last night's run ended normally:** `VBox.log.1` shows `POWERING_OFF → OFF` with the guest state dump, and on 12-05 OpenSearch was `yellow` with the usual 54 unassigned replicas. The interrupted hotload had in fact finished: image `frikky/shuffle:enrich-lab_1.0.0` (`7acba5b588e2`) built 22:37:34 UTC; no leftover containers.
- **Not the device bridge:** soc-tools booted 17:15:26 UTC on 12-05 and logged soft lockups at 274, 274, 335, 396 and 396 s (17:20:00–17:22:02), before Claude's first access at 17:24:56. More followed every ~61 s (all `stuck for 31–57s`, mostly in `swapper/0:0`, the idle task), with an RCU starvation at 640 s; load average 70.9; backend ready after 8 min 23 s. `vmmem` (532 MB) was running, but lockups had started before Claude used it.
- **Facts:** guest clocksource `tsc` (available: `tsc kvm-clock acpi_pm`), `Hypervisor detected: KVM` (VirtualBox's KVM paravirtualisation: `paravirtprovider="default"`, `effparavirtprovider="kvm"`, `GIM: Using provider 'KVM'`); 2 vCPUs, 4608 MB, nested paging, large pages, VPID on. That run's `VBox.log` had 11 `TM: Giving up catch-up` lines (95.5 s lag at 00:04:52 VM time, 88.3 s at 00:06:54).
- **Reading:** the lockups were idle virtual CPUs whose timer wake-ups weren't delivered for up to a minute (the kernel's own text on 12-04: "Possible timer handling issue"). Windows throttles "background" processes, including their timers, and `VBoxHeadless` has no window.
- **Fix (17:31:33 UTC):** `powercfg /powerthrottling disable /path "C:\Program Files\Oracle\VirtualBox\VBoxHeadless.exe"` in an administrator PowerShell (`powercfg /powerthrottling list`: "Never On"). The running VM kept locking up (17:32:13–17:36:05, shorter: 56 → 23 s), so the setting applies to a newly started process: clean restart with `Stop-LabVM` (poweroff 17:38:02), started 17:38:42, booted 17:38:46.
- **Result at 17:49:13 (10 min after boot):** **0 soft lockups** (about 10 in the same window before), load average **0.34 / 0.37 / 0.16**. Discord and League were open both times. One line remains to watch: `rcu_preempt kthread starved for 446585 jiffies! g-223 … RCU_GP_WAIT_FQS(5)` at 460.8 s (one report, early in the boot).
- **Undo:** `powercfg /powerthrottling reset /path "C:\Program Files\Oracle\VirtualBox\VBoxHeadless.exe"`. Every VM is started headless, so the setting covers all four.

## Follow-up 2026-12-06: lockups back despite the throttling fix

- **Boot:** `VBoxHeadless` started 15:29:34 UTC on `enrich-workflow-2026-12-06`; backend ready 15:30:59. Laptop: 3.48 GB free, on the charger, Discord and the League launcher open.
- **Soft lockups:** 17 by 15:51 UTC (15:32:13 to 15:50:59), almost exactly every 61 s, with one gap of 4 minutes (15:45:26 to 15:49:30). Each lasted 21–57 s, mostly CPU#1 in `containerd-shim`, also `G1 Refine` (OpenSearch's JVM), `nginx`, `containerd` and `systemd-network`; twice on both CPUs at once. One RCU starvation line. Load average 0.24 at 15:47:42, 36.55 at 15:51:16. Same signature as before the 12-05 fix.
- **Laptop side, ruled out:** the throttling exception was still "Never On"; the VM ran as `VBoxHeadless` (three processes, started after the exception); battery status 2 (on the charger); power plan *Legion Balance Mode* with no Windows power-mode overlay, power button white (Balanced, not Quiet). Not Claude's file access either: the lockups started 14 minutes before it.
- **The CPU was free:** host CPU 6 % busy, processor performance 166 % (boosting). Busiest processes: `VBoxHeadless` 53 % of one core, System 14, Discord 12, audiodg 7. But `VBox.log` had **7 `TM: Giving up catch-up` lines in 25 minutes** (lags 61.7–76.9 s, 568.9 s in total). So the VM's timers weren't delivered on time although the host had CPU to spare.
- **Test: paravirtualization provider `hyperv` (failed, reverted).** soc-tools shut down cleanly with `Stop-LabVM` (poweroff 15:58:35 UTC), `modifyvm soc-tools --paravirt-provider hyperv` (was `default`, which means KVM for this Linux guest), started headless at about 15:59. About 4 minutes later the console showed kernel time **8,355 s**, lockups "stuck for 1798s", "1984s" and "834s", systemd watchdog timeouts for `systemd-udevd` and `systemd-resolved`, and `fwupd` failing: **the guest clock ran far too fast** with the Hyper-V clock interface under VirtualBox on Windows' hypervisor.
- **Recovery (about 16:05 UTC):** a clean shutdown wasn't safe, because every shutdown timeout would run out at once and could kill OpenSearch and IRIS's PostgreSQL in the middle of a write. So the VM was powered off (`controlvm soc-tools poweroff`, a deliberate exception to the stop routine) and snapshot `enrich-workflow-2026-12-06` was restored. The restore brought back the disk and the settings: `paravirtprovider="default"`, `CurrentSnapshotName="enrich-workflow-2026-12-06"`. Nothing was lost: no workflow had run and no key had been used since that snapshot.
- **Lesson:** don't use `--paravirt-provider hyperv` for the Linux VMs on this laptop.
- **Next test:** restart Windows, then start soc-tools before opening Discord or the League launcher, and check `dmesg` about 12 minutes after boot.
- **Windows restart test (16:10:49 UTC boot):** laptop restarted, Discord and the League launcher closed, 8.98 GB free. Backend ready 16:14:52. Still 9 soft lockups by 16:22:34 (every ~61 s from 16:16:34, 22–57 s each), 5 RCU starvation lines, load average 96.27 at 16:22:36. So neither today's Windows session nor Discord or League is the cause.
- **`VBox.log` comparison** (`TM: Giving up catch-up` lines; total lag over VM run time):

  | Run | Give-ups | Lag accepted | Share of run time |
  |---|---|---|---|
  | 12-05 22:35 UTC (the session that finished 4.6e; workflows ran in about 5 s) | 69 in 108 min | 4,451 s | 68 % |
  | 12-06 15:29 UTC | 9 in 28 min | 734 s | 44 % |
  | 12-06 16:10 UTC (after the Windows restart) | 8 in 13 min | 578 s | 73 % |

  Same Windows build (10.0.26300.9974) and VirtualBox 7.2.6 in all three, and every log says `NEM: NEMR3Init: Snail execution mode is active!` (VT-x not available because Memory Integrity keeps Windows' hypervisor running). Almost every give-up is at a lag of 60–61 s, about once a minute: VirtualBox's timer clock for the VM stands still for a minute, then jumps. That matches the ~61 s rhythm of the guest's soft lockups.
- **Reading:** this is the normal state of soc-tools under VirtualBox's Hyper-V ("snail") mode on this laptop, and it was just as bad during the session that worked. The throttling fix of 12-05 removed the worst stalls (load 70 → under 2 once settled), not this. What varies from boot to boot is how many soft lockups the guest reports, mostly while the containers start.
- **Decision (Claude's recommendation):** carry on, and treat the stalls as a known limitation. Before heavy steps (app image builds, MISP start), wait until the VM has settled: 1-minute load under 3 and no new lockup for 3 minutes. Integrations must tolerate a stall of up to a minute (time-outs, retries, the replay script in 4.7). The real fix would be running VirtualBox without Windows' hypervisor (Memory Integrity off, and possibly other Hyper-V features), which the user chose not to do on 2026-11-25.
- **Knock-on effect found the same day:** the stalls also trip systemd's 3-minute service watchdog. In the 16:10 boot it killed `systemd-logind` (16:17:52), `systemd-udevd` and `systemd-networkd` (16:20:55). systemd restarted them, but the new `systemd-networkd` kept the NAT address and route while losing the DNS server, and didn't register on D-Bus (`networkctl renew` failed: `dbus-org.freedesktop.network1.service not found`). Result: no DNS in the VM or in any container, so the Discord Lab app failed with `ConnectionError` (16:34) while everything else looked healthy. A manual `systemctl restart systemd-networkd` (16:42) brought DNS back; t1 then reached Discord (16:43).
- **Mitigation (16:45 UTC):** `WatchdogSec=15min` drop-ins for journald, logind, networkd, resolved, udevd and timesyncd (changelog). To check in 4.7: Wazuh-SOC runs in the same VirtualBox mode, so look for `Watchdog timeout` in its journal too. Worth adding to the before-session checks: `sudo journalctl -b | grep -ci 'watchdog timeout'` and `resolvectl dns enp0s3`.
