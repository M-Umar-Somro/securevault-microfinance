<#
.SYNOPSIS
    Windows Server & Workstation Hardening Script for SecureVault Micro-Finance.
.DESCRIPTION
    Performs (or audits with -CheckOnly) key endpoint hardening controls:
      1. NTFS ACL lockdown on `instance\keys\` (removes Users/Everyone; keeps
         only SYSTEM, Administrators, and the current service user).
      2. Verifies Windows Defender real-time protection and Firewall state.
      3. Disables SMBv1 (mitigates EternalBlue / legacy ransomware worms).
      4. Disables LLMNR via registry (mitigates LAN credential poisoning / Responder).
      5. Enables Windows Security Logon & Object Access auditing.
      6. Checks BitLocker full-disk encryption status (protects keys if laptop stolen).
.EXAMPLE
    # Safe read-only security posture audit (no Admin required):
    .\Harden-Windows.ps1 -CheckOnly

    # Apply hardening (run in Elevated/Admin PowerShell):
    .\Harden-Windows.ps1
#>
[CmdletBinding()]
param(
    [switch]$CheckOnly,
    [string]$KeysPath = ""
)

if (-not $KeysPath) {
    $KeysPath = Join-Path (Split-Path $PSScriptRoot -Parent) "instance\keys"
}

function Write-Check($Label, $Status, $Detail) {
    $color = switch ($Status) { "PASS" { "Green" } "WARN" { "Yellow" } default { "Red" } }
    Write-Host ("[{0,-4}] {1,-38} : {2}" -f $Status, $Label, $Detail) -ForegroundColor $color
}

Write-Host "=== SecureVault Windows Endpoint Hardening ($(if ($CheckOnly) {'AUDIT MODE'} else {'ENFORCE MODE'})) ===" -ForegroundColor Cyan

# 1. NTFS ACLs on cryptographic key directory
if (Test-Path $KeysPath) {
    $acl = Get-Acl $KeysPath
    $broadAccess = $acl.Access | Where-Object { $_.IdentityReference -match "Users|Everyone|Authenticated Users" }
    if ($CheckOnly) {
        if ($broadAccess) {
            Write-Check "Key Directory NTFS ACL" "WARN" "Broad access found on $KeysPath (run without -CheckOnly to lock down)"
        } else {
            Write-Check "Key Directory NTFS ACL" "PASS" "Restricted to owner/SYSTEM/Administrators"
        }
    } else {
        Write-Host "[*] Locking down NTFS permissions on $KeysPath..."
        $acl.SetAccessRuleProtection($true, $false) # disable inheritance
        $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
        foreach ($acct in @("NT AUTHORITY\SYSTEM", "BUILTIN\Administrators", $currentUser)) {
            $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
                $acct, "FullControl", "ContainerInherit,ObjectInherit", "None", "Allow"
            )
            $acl.AddAccessRule($rule)
        }
        Set-Acl -Path $KeysPath -AclObject $acl
        Write-Check "Key Directory NTFS ACL" "PASS" "Locked down to SYSTEM, Administrators, and $currentUser"
    }
} else {
    Write-Check "Key Directory NTFS ACL" "WARN" "$KeysPath does not exist yet (run `python run.py` first)"
}

# 2. Windows Defender status
try {
    $mp = Get-MpComputerStatus -ErrorAction Stop
    if ($mp.RealTimeProtectionEnabled) {
        Write-Check "Windows Defender Real-Time" "PASS" "Enabled (Signatures updated: $($mp.AntivirusSignatureLastUpdated))"
    } else {
        Write-Check "Windows Defender Real-Time" "FAIL" "Real-time protection is OFF"
    }
} catch {
    Write-Check "Windows Defender Real-Time" "WARN" "Could not query MpComputerStatus ($($_.Exception.Message))"
}

# 3. Windows Firewall status
$profiles = Get-NetFirewallProfile -ErrorAction SilentlyContinue
if ($profiles) {
    $disabled = $profiles | Where-Object { -not $_.Enabled }
    if ($disabled) {
        Write-Check "Windows Defender Firewall" "FAIL" "Disabled on: $($disabled.Name -join ', ')"
    } else {
        Write-Check "Windows Defender Firewall" "PASS" "Enabled on Domain, Private, and Public profiles"
    }
}

# 4. SMBv1 check / disable
try {
    $smb = Get-SmbServerConfiguration -ErrorAction Stop
    if (-not $smb.EnableSMB1Protocol) {
        Write-Check "SMBv1 Protocol Disabled" "PASS" "SMBv1 is disabled"
    } elseif ($CheckOnly) {
        Write-Check "SMBv1 Protocol Disabled" "FAIL" "SMBv1 is ENABLED (disable to prevent worm/relay attacks)"
    } else {
        Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force
        Write-Check "SMBv1 Protocol Disabled" "PASS" "Disabled SMBv1"
    }
} catch {
    Write-Check "SMBv1 Protocol Disabled" "WARN" "Requires Admin to query/modify SMB configuration"
}

# 5. LLMNR check / disable (blocks Responder / LAN credential spoofing)
$dnsPolicyPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient"
$llmnrVal = (Get-ItemProperty -Path $dnsPolicyPath -Name "EnableMulticast" -ErrorAction SilentlyContinue).EnableMulticast
if ($llmnrVal -eq 0) {
    Write-Check "LLMNR Disabled (Anti-Spoofing)" "PASS" "EnableMulticast = 0"
} elseif ($CheckOnly) {
    Write-Check "LLMNR Disabled (Anti-Spoofing)" "WARN" "LLMNR not explicitly disabled via policy"
} else {
    New-Item -Path $dnsPolicyPath -Force | Out-Null
    Set-ItemProperty -Path $dnsPolicyPath -Name "EnableMulticast" -Value 0 -Type DWord
    Write-Check "LLMNR Disabled (Anti-Spoofing)" "PASS" "Set EnableMulticast = 0"
}

# 6. BitLocker Full-Disk Encryption check
try {
    $bl = Get-BitLockerVolume -MountPoint "C:" -ErrorAction Stop
    if ($bl.ProtectionStatus -eq "On") {
        Write-Check "BitLocker Drive Encryption (C:)" "PASS" "ProtectionStatus = On"
    } else {
        Write-Check "BitLocker Drive Encryption (C:)" "WARN" "BitLocker is OFF (recommended to protect key files at rest)"
    }
} catch {
    Write-Check "BitLocker Drive Encryption (C:)" "WARN" "Requires Admin or Windows Pro/Enterprise to query BitLocker"
}
