# Mini SOC: block every inbound connection from the lab network to the laptop (192.168.56.1).
# Run once in PowerShell opened as Administrator.
#
# Why: the laptop sits on the same host-only network as Kali and the victim. Windows doesn't put the
# VirtualBox host-only adapter in any network profile, so we can't rely on the Public profile.
# Nothing in the lab needs to open connections TO the laptop. The agent, SSH and the browser all
# connect outward, and their replies are still allowed. In Windows Firewall, a block rule beats any allow rule.
#
# Undo: Remove-NetFirewallRule -DisplayName "MiniSOC - block inbound from lab network"

New-NetFirewallRule -DisplayName "MiniSOC - block inbound from lab network" `
  -Direction Inbound -Action Block -RemoteAddress 192.168.56.0/24 -Profile Any `
  -Description "Mini SOC: nothing in the lab may open connections to the laptop. Outbound (Wazuh agent, SSH, browser) still works."
