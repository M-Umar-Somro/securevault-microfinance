<#
.SYNOPSIS
    Windows Defender Firewall policy for the SecureVault Micro-Finance Server.
.DESCRIPTION
    Implements a default-deny inbound policy tailored to SecureVault's 3-machine
    office LAN (1 server + 2 staff workstations):
      - Enables Windows Defender Firewall on Private, Domain, and Public profiles.
      - Default inbound action: Block; default outbound action: Allow.
      - Allows TCP 8443 (SecureVault HTTPS) ONLY from the authorised office LAN subnet.
      - Explicitly blocks insecure legacy ports (HTTP 80, Telnet 23, SMB 445) inbound.
      - Enables dropped-packet logging for IT operations / incident response.
.EXAMPLE
    # Preview rules without modifying the system:
    .\Configure-Firewall-Server.ps1 -OfficeSubnet "192.168.10.0/24" -WhatIf

    # Apply policy (requires Administrator PowerShell):
    .\Configure-Firewall-Server.ps1 -OfficeSubnet "192.168.10.0/24"

    # Remove SecureVault rules cleanly after lab demo:
    .\Configure-Firewall-Server.ps1 -Rollback
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$OfficeSubnet = "192.168.10.0/24",
    [int]$AppPort = 8443,
    [switch]$Rollback
)

$GroupName = "SecureVault-MicroFinance"

if ($Rollback) {
    Write-Host "[*] Removing firewall rules in group '$GroupName'..." -ForegroundColor Yellow
    if ($PSCmdlet.ShouldProcess($GroupName, "Remove-NetFirewallRule")) {
        Get-NetFirewallRule -Group $GroupName -ErrorAction SilentlyContinue | Remove-NetFirewallRule
        Write-Host "[+] Rollback complete." -ForegroundColor Green
    }
    return
}

Write-Host "=== Applying SecureVault Windows Firewall Policy ===" -ForegroundColor Cyan
Write-Host "    Allowed Office Subnet : $OfficeSubnet"
Write-Host "    SecureVault HTTPS Port: TCP/$AppPort"

# 1. Enable firewall & default-deny inbound across all profiles + enable drop logging
foreach ($prof in @("Domain", "Private", "Public")) {
    if ($PSCmdlet.ShouldProcess("Profile $prof", "Set-NetFirewallProfile default-deny inbound & logging")) {
        Set-NetFirewallProfile -Profile $prof `
            -Enabled True `
            -DefaultInboundAction Block `
            -DefaultOutboundAction Allow `
            -LogBlocked True `
            -LogMaxSizeKilobytes 16384 `
            -LogFileName "%SystemRoot%\System32\LogFiles\Firewall\pfirewall.log"
    }
}

# Remove older SecureVault rules for idempotency
Get-NetFirewallRule -Group $GroupName -ErrorAction SilentlyContinue | Remove-NetFirewallRule -Confirm:$false

# 2. Allow HTTPS (TCP 8443) ONLY from the internal office subnet
if ($PSCmdlet.ShouldProcess("TCP/$AppPort from $OfficeSubnet", "New-NetFirewallRule Allow")) {
    New-NetFirewallRule `
        -DisplayName "SecureVault - Allow HTTPS ($AppPort) from Office LAN" `
        -Group $GroupName `
        -Direction Inbound `
        -Action Allow `
        -Protocol TCP `
        -LocalPort $AppPort `
        -RemoteAddress $OfficeSubnet `
        -Profile Private,Domain `
        -Description "Allows staff workstations to reach SecureVault over TLS 1.2+/1.3." | Out-Null
}

# 3. Explicitly block high-risk inbound ports (defence-in-depth even on Private profile)
$BlockedPorts = @(
    @{ Name = "Block Cleartext HTTP (80)";   Port = 80  },
    @{ Name = "Block Cleartext Dev (5000)";  Port = 5000 },
    @{ Name = "Block Telnet (23)";           Port = 23  },
    @{ Name = "Block SMB File Share (445)";  Port = 445 },
    @{ Name = "Block RDP from Public (3389)";Port = 3389 }
)

foreach ($item in $BlockedPorts) {
    if ($PSCmdlet.ShouldProcess("TCP/$($item.Port)", "New-NetFirewallRule Block")) {
        New-NetFirewallRule `
            -DisplayName "SecureVault - $($item.Name)" `
            -Group $GroupName `
            -Direction Inbound `
            -Action Block `
            -Protocol TCP `
            -LocalPort $item.Port `
            -Profile Any | Out-Null
    }
}

Write-Host "[+] Firewall policy applied. Active SecureVault rules:" -ForegroundColor Green
Get-NetFirewallRule -Group $GroupName | Select-Object DisplayName, Direction, Action, Enabled | Format-Table -AutoSize
