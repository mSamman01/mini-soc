# Stop-LabVM.ps1: shut a lab VM down cleanly from inside (over SSH), wait until it is off,
# then optionally take a powered-off snapshot. Follows the lab's stop routine: never "Power off".
#
# Load it into the current PowerShell window first:   . .\Stop-LabVM.ps1
# Examples (stop order: Kali, the victim, soc-tools, Wazuh last):
#   Stop-LabVM "kali-linux-2026.3-virtualbox-amd64" "kali@192.168.56.40" "lab-ready-2026-11-28" "Clock fix in place"
#   Stop-LabVM "aegis-victim" "labadmin@192.168.56.30"                      # no snapshot
#   Stop-LabVM "Wazuh-SOC" "msamman@192.168.56.105" "misp-rules-2026-11-28" "MISP rules 100200-100205"
#
# SSH asks for the password, then sudo asks for it again. The snapshot is taken only if the VM
# really reached "poweroff" within 5 minutes.

$vbox = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"

function Stop-LabVM {
  param(
    [Parameter(Mandatory)] [string] $Vm,          # VirtualBox VM name
    [Parameter(Mandatory)] [string] $SshTarget,   # user@ip
    [string] $SnapshotName,                       # leave out for no snapshot
    [string] $SnapshotDescription = ""
  )
  "--- $Vm ---"
  ssh -t $SshTarget "sudo systemctl poweroff"
  $i = 0
  while (((& $vbox list runningvms) -match [regex]::Escape("`"$Vm`"")) -and $i -lt 60) { Start-Sleep 5; $i++ }
  $state = (& $vbox showvminfo $Vm --machinereadable | Select-String '^VMState=').Line
  "$Vm -> $state"
  if ($SnapshotName) {
    if ($state -eq 'VMState="poweroff"') {
      & $vbox snapshot $Vm take $SnapshotName --description $SnapshotDescription
    } else {
      "STOP: $Vm isn't powered off, so no snapshot was taken."
    }
  }
}
