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
