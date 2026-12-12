//go:build windows

package main

import (
	"context"
	"encoding/json"
	"fmt"
)

// The same data the old windows-inventory.ps1 scheduled task sent:
// installed programs from both registry views (a 32-bit program on 64-bit
// Windows is only listed under WOW6432Node), applied updates, and the
// Windows build. SEER matches these against known vulnerabilities.
const windowsInventoryScript = `
$paths = @(
  'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
  'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
)
$programs = @(Get-ItemProperty $paths -ErrorAction SilentlyContinue |
  Where-Object { $_.DisplayName } |
  ForEach-Object { [PSCustomObject]@{ name = [string]$_.DisplayName; version = [string]$_.DisplayVersion; publisher = [string]$_.Publisher } })
$hotfixes = @(Get-HotFix -ErrorAction SilentlyContinue | ForEach-Object {
  [PSCustomObject]@{ id = [string]$_.HotFixID; installed_on = $(if ($_.InstalledOn) { $_.InstalledOn.ToString('yyyy-MM-dd') } else { '' }) } })
$os = Get-CimInstance Win32_OperatingSystem

# Security posture. Each fact is read on its own; one that cannot be read
# (a Home edition has no BitLocker cmdlets) is sent as null, never guessed.
function Get-Fact([scriptblock]$Read) { try { & $Read } catch { $null } }
function Get-Reg([string]$Path, [string]$Name) {
  Get-Fact { (Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop).$Name }
}
$mp = Get-Fact { Get-MpComputerStatus -ErrorAction Stop }
# With another antivirus installed, Defender runs in passive mode and reports
# real-time protection as off; that is not a weakness.
$defenderPrimary = $mp -and ([string]$mp.AMRunningMode -eq '' -or [string]$mp.AMRunningMode -eq 'Normal')
$firewallOff = Get-Fact { @(Get-NetFirewallProfile -ErrorAction Stop | Where-Object { -not $_.Enabled } | ForEach-Object { [string]$_.Name }) }
$smb = Get-Fact { Get-SmbServerConfiguration -ErrorAction Stop }
$denyRdp = Get-Reg 'HKLM:\System\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
$nla = Get-Reg 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication'
$lua = Get-Reg 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA'
$guest = Get-Fact { (Get-LocalUser -ErrorAction Stop | Where-Object { $_.SID.Value -like '*-501' }).Enabled }
$autoLogon = Get-Reg 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon' 'AutoAdminLogon'
$defaultPassword = Get-Reg 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon' 'DefaultPassword'
$wdigest = Get-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential'
$ppl = Get-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL'
$multicast = Get-Reg 'HKLM:\Software\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast'
$bitlocker = Get-Fact { [string](Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop).ProtectionStatus }
$admins = Get-Fact { @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | ForEach-Object { [string]$_.Name }) }

$posture = [PSCustomObject]@{
  defender_realtime = $(if ($defenderPrimary) { [bool]$mp.RealTimeProtectionEnabled } else { $null })
  defender_antivirus = $(if ($defenderPrimary) { [bool]$mp.AntivirusEnabled } else { $null })
  # A machine that never updated reports 4294967295 days; cap it.
  defender_signature_age_days = $(if ($defenderPrimary) { [int][Math]::Min([double]$mp.AntivirusSignatureAge, 99999) } else { $null })
  defender_tamper_protection = $(if ($defenderPrimary -and $null -ne $mp.IsTamperProtected) { [bool]$mp.IsTamperProtected } else { $null })
  firewall_profiles_off = $(if ($null -ne $firewallOff) { @($firewallOff) } else { @() })
  smb1_enabled = $(if ($smb) { [bool]$smb.EnableSMB1Protocol } else { $null })
  rdp_enabled = $(if ($null -ne $denyRdp) { $denyRdp -eq 0 } else { $null })
  rdp_nla = $(if ($null -ne $nla) { $nla -eq 1 } else { $null })
  uac_enabled = $(if ($null -ne $lua) { $lua -eq 1 } else { $null })
  guest_enabled = $(if ($null -ne $guest) { [bool]$guest } else { $null })
  autologon_password = ([string]$autoLogon -eq '1') -and -not [string]::IsNullOrEmpty([string]$defaultPassword)
  wdigest_plaintext = ($wdigest -eq 1)
  lsa_protection = ($ppl -eq 1 -or $ppl -eq 2)
  llmnr_enabled = -not ($multicast -eq 0)
  bitlocker_system_drive = $(if ($bitlocker) { $bitlocker -eq 'On' } else { $null })
  local_admins = $(if ($null -ne $admins) { @($admins) } else { @() })
}

[PSCustomObject]@{
  manager = 'windows'; os_id = 'windows'
  os_name = [string]$os.Caption; os_version = [string]$os.Version; os_build = [string]$os.BuildNumber
  packages = $programs; hotfixes = $hotfixes; posture = $posture
} | ConvertTo-Json -Depth 4 -Compress
`

func collectInventory(ctx context.Context) (*Inventory, error) {
	out, err := powershellOutput(ctx, windowsInventoryScript)
	if err != nil {
		return nil, fmt.Errorf("could not read installed software: %w", err)
	}

	var inventory Inventory
	if err := json.Unmarshal([]byte(out), &inventory); err != nil {
		return nil, fmt.Errorf("unexpected inventory output: %w", err)
	}

	inventory.Manager, inventory.OSID = "windows", "windows"

	if len(inventory.Packages) > maxPackages {
		inventory.Packages = inventory.Packages[:maxPackages]
	}
	if inventory.Packages == nil {
		inventory.Packages = []Package{}
	}

	return &inventory, nil
}
