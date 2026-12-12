# SEER Windows installer
#
# Installs the SEER agent as a Windows service ("SEER Agent"). It reads the
# Windows Event Log (Security, System, PowerShell, Defender, and Sysmon if
# installed), reports installed software and updates, and - only if you
# enable it - lets SEER respond to attacks on this machine.
#
# Run in an elevated PowerShell window (Run as administrator):
#
#   powershell -ExecutionPolicy Bypass -File .\install.ps1 `
#       -ServerUrl https://seer.yourcompany.com -Key <device key>
#
# Options:
#   -Response          let SEER respond to attacks on this machine: block an
#                      IP with Windows Firewall, lock a local account, sign a
#                      user out. Every command must carry SEER's signature,
#                      and nothing happens until an administrator switches
#                      response on (practice or live) for this device in SEER.
#   -Protect "a,b"     addresses or networks SEER must never block (your
#                      office, VPN, monitoring), e.g. "10.0.0.0/8,203.0.113.5"
#   -CAFile <path>     trust SEER's own certificate authority (a server that
#                      uses Caddy's internal certificate), e.g. root.crt
#   -NoAuditPolicy     leave Windows audit settings alone (see below)
#   -Uninstall         remove the agent, first lifting every block and lock
#                      SEER added
#
# What it changes on this machine:
#   - C:\Program Files\SEER\seer-agent.exe and the "SEER Agent" service
#     (runs as LocalSystem, which reading the Security log requires)
#   - C:\ProgramData\SEER, readable only by SYSTEM and Administrators,
#     holding the device key and the agent's state
#   - unless -NoAuditPolicy: turns on the Windows auditing SEER's detections
#     read (process creation with command lines, logons, account and group
#     changes, scheduled tasks and services) and PowerShell script block
#     logging. A domain Group Policy may override these.

[CmdletBinding()]
param(
    [string]$ServerUrl = '',
    [string]$Key = '',
    [switch]$Response,
    [string]$Protect = '',
    [string]$CAFile = '',
    [switch]$NoAuditPolicy,
    [switch]$Uninstall
)

$ErrorActionPreference = 'Stop'

$ServiceName = 'SeerAgent'
$InstallDir  = Join-Path $env:ProgramFiles 'SEER'
$DataDir     = Join-Path $env:ProgramData 'SEER'
$Exe         = Join-Path $InstallDir 'seer-agent.exe'
$ConfigPath  = Join-Path $DataDir 'config.json'
$Responder   = Join-Path $DataDir 'responder.json'

function Say([string]$Message) { Write-Host $Message }

# Go's JSON reader refuses a byte-order mark, which Set-Content -Encoding
# UTF8 adds in Windows PowerShell. Write plain UTF-8 instead.
function Write-Utf8([string]$Path, [string]$Text) {
    [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding $false))
}

$principal = New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this in an elevated PowerShell window (right-click PowerShell, Run as administrator).'
}

function Remove-SeerService {
    $existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($existing) {
        if ($existing.Status -ne 'Stopped') { Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue }
        & sc.exe delete $ServiceName | Out-Null
    }
}

# Lift everything SEER added (firewall rules, locked accounts) using the
# installed agent, before the agent that can do it is removed.
function Invoke-ResponderReset {
    if ((Test-Path $Exe) -and (Test-Path $Responder)) {
        & $Exe responder-reset
    }
}

if ($Uninstall) {
    Invoke-ResponderReset
    Remove-SeerService
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $InstallDir, $DataDir
    Say 'SEER agent removed. The device stays registered in SEER until you disconnect it there.'
    return
}

# ---- check the inputs -------------------------------------------------------

if (-not $ServerUrl) { throw 'Give -ServerUrl, e.g. -ServerUrl https://seer.yourcompany.com' }
if (-not $Key)       { throw "Give -Key with this device's key (shown once in SEER when you add the device)." }

$ServerUrl = $ServerUrl.TrimEnd('/')
if (-not ($ServerUrl -like 'https://*' -or $ServerUrl -like 'http://localhost*' -or $ServerUrl -like 'http://127.0.0.1*')) {
    throw '-ServerUrl must start with https:// (the device key must not travel unencrypted).'
}

$protected = @()
if ($Protect) {
    foreach ($entry in $Protect.Split(',')) {
        $entry = $entry.Trim()
        if (-not $entry) { continue }
        if ($entry -notmatch '^[0-9A-Fa-f.:/]+$') { throw "-Protect: '$entry' is not an address or network." }
        $protected += $entry
    }
}

$arch = $env:PROCESSOR_ARCHITEW6432
if (-not $arch) { $arch = $env:PROCESSOR_ARCHITECTURE }
switch ($arch) {
    'AMD64' { $target = 'windows-amd64' }
    'ARM64' { $target = 'windows-arm64' }
    default { throw "Unsupported processor: $arch (SEER supports 64-bit Intel/AMD and ARM)." }
}

# ---- trust SEER's certificate ---------------------------------------------

[System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12

$caPath = ''
if ($CAFile) {
    $resolved = (Resolve-Path $CAFile).Path
    $caCert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 $resolved

    # Trust SEER's own authority for these downloads, and only it: the
    # server's certificate must chain to exactly this root and match the
    # server's name. Nothing is added to the machine's certificate store.
    if (-not ('SeerTrust' -as [type])) {
        Add-Type -TypeDefinition @'
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
public static class SeerTrust {
    public static X509Certificate2 Root;
    public static bool Check(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errors) {
        if (errors == SslPolicyErrors.None) return true;
        if ((errors & SslPolicyErrors.RemoteCertificateNameMismatch) != 0) return false;
        if (cert == null || Root == null) return false;
        X509Chain custom = new X509Chain();
        custom.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        custom.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;
        custom.ChainPolicy.ExtraStore.Add(Root);
        if (!custom.Build(new X509Certificate2(cert))) return false;
        X509Certificate2 top = custom.ChainElements[custom.ChainElements.Count - 1].Certificate;
        return top.Thumbprint == Root.Thumbprint;
    }
}
'@
    }
    [SeerTrust]::Root = $caCert
    [System.Net.ServicePointManager]::ServerCertificateValidationCallback =
        [System.Delegate]::CreateDelegate([System.Net.Security.RemoteCertificateValidationCallback], [SeerTrust].GetMethod('Check'))
}

$web = New-Object System.Net.WebClient

# ---- download and verify ------------------------------------------------------

$temp = Join-Path ([System.IO.Path]::GetTempPath()) ('seer-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temp | Out-Null

try {
    Say "Downloading the agent from $ServerUrl ..."
    $download = Join-Path $temp 'seer-agent.exe'
    try {
        $web.DownloadFile("$ServerUrl/api/v1/agent/download/$target", $download)
        $checksum = $web.DownloadString("$ServerUrl/api/v1/agent/download/$target.sha256")
    } catch {
        throw "Download failed: $($_.Exception.Message). Is the address right, and does this machine trust SEER's certificate? (see -CAFile)"
    }

    $expected = ($checksum.Trim() -split '\s+')[0].ToLower()
    $actual = (Get-FileHash -Algorithm SHA256 -Path $download).Hash.ToLower()
    if (-not $expected -or $expected -ne $actual) {
        throw 'Checksum mismatch: the download is damaged or was tampered with. Nothing was installed.'
    }

    # ---- files ------------------------------------------------------------------

    # A previous install that had response on, reinstalled without it:
    # lift its blocks and locks first, while the agent that made them is here.
    if (-not $Response -and (Test-Path $Responder)) {
        Say 'Response is being switched off: lifting the blocks and locks SEER added ...'
        Invoke-ResponderReset
        Remove-Item -Force $Responder
    }

    $existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($existing -and $existing.Status -ne 'Stopped') {
        Stop-Service -Name $ServiceName -Force
    }

    New-Item -ItemType Directory -Force -Path $InstallDir, $DataDir | Out-Null
    Copy-Item -Force $download $Exe

    # Only SYSTEM (S-1-5-18) and Administrators (S-1-5-32-544): this folder
    # holds the device key. SIDs, not names, so it works in every language.
    & icacls.exe $DataDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null

    if ($CAFile) {
        # Always written as PEM, which the agent reads, even when the file
        # given was a binary .cer exported from a browser.
        $caPath = Join-Path $DataDir 'ca.crt'
        $pem = "-----BEGIN CERTIFICATE-----`n" +
            [System.Convert]::ToBase64String($caCert.RawData, [System.Base64FormattingOptions]::InsertLineBreaks) +
            "`n-----END CERTIFICATE-----`n"
        Write-Utf8 $caPath $pem
    }

    $config = [ordered]@{
        server_url = $ServerUrl
        api_key    = $Key
        state_dir  = (Join-Path $DataDir 'state')
    }
    if ($caPath) { $config['ca_file'] = $caPath }
    Write-Utf8 $ConfigPath ($config | ConvertTo-Json)

    # ---- response (optional) ---------------------------------------------------

    if ($Response) {
        Say 'Setting up response ...'
        $signing = $web.DownloadString("$ServerUrl/api/v1/agent/signing-key") | ConvertFrom-Json
        if (-not $signing.public_key -or $signing.public_key.Length -ne 44) {
            throw "SEER returned an unexpected command-signing key."
        }

        $responderConfig = [ordered]@{
            public_key = $signing.public_key
            device     = $Key.Split('.')[0]
            server_url = $ServerUrl
            protected  = @($protected)
            min_uid    = 1000
            journal    = (Join-Path $DataDir 'responder\journal.json')
        }
        Write-Utf8 $Responder ($responderConfig | ConvertTo-Json)
    }

    # ---- Windows auditing ---------------------------------------------------------

    if (-not $NoAuditPolicy) {
        Say 'Turning on the Windows auditing SEER reads ...'

        # Subcategory GUIDs are the same in every Windows language; the
        # names are not.
        $subcategories = [ordered]@{
            'Process Creation (4688)'           = '{0CCE922B-69AE-11D9-BED3-505054503030}'
            'Logon (4624, 4625, 4648)'          = '{0CCE9215-69AE-11D9-BED3-505054503030}'
            'Account Lockout'                   = '{0CCE9217-69AE-11D9-BED3-505054503030}'
            'User Account Management (4720...)' = '{0CCE9235-69AE-11D9-BED3-505054503030}'
            'Security Group Management (4732)'  = '{0CCE9237-69AE-11D9-BED3-505054503030}'
            'Security System Extension (4697)'  = '{0CCE9211-69AE-11D9-BED3-505054503030}'
            'Other Object Access (4698)'        = '{0CCE9227-69AE-11D9-BED3-505054503030}'
        }
        foreach ($name in $subcategories.Keys) {
            & auditpol.exe /set "/subcategory:$($subcategories[$name])" /success:enable /failure:enable | Out-Null
            if ($LASTEXITCODE -eq 0) { Say "  on: $name" } else { Say "  could not turn on: $name" }
        }

        # Include the command line in 4688, which is what the detections read.
        $audit = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
        New-Item -Force -Path $audit | Out-Null
        New-ItemProperty -Force -Path $audit -Name 'ProcessCreationIncludeCmdLine_Enabled' -PropertyType DWord -Value 1 | Out-Null
        Say '  on: command lines in process creation events'

        # PowerShell script block logging (4104): the code that really ran,
        # after any -EncodedCommand is decoded.
        $blocks = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
        New-Item -Force -Path $blocks | Out-Null
        New-ItemProperty -Force -Path $blocks -Name 'EnableScriptBlockLogging' -PropertyType DWord -Value 1 | Out-Null
        Say '  on: PowerShell script block logging'
    }

    # ---- the service ------------------------------------------------------------

    $binaryPath = "`"$Exe`" -config `"$ConfigPath`" service"
    if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
        # Update the existing service through the registry: Windows
        # PowerShell mangles quotes inside arguments passed to sc.exe.
        $serviceKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"
        Set-ItemProperty -Path $serviceKey -Name 'ImagePath' -Value $binaryPath
        Set-Service -Name $ServiceName -StartupType Automatic
    } else {
        New-Service -Name $ServiceName -BinaryPathName $binaryPath -DisplayName 'SEER Agent' `
            -StartupType Automatic -Description 'Sends this machine''s security events to SEER and, if enabled, carries out signed response commands.' | Out-Null
    }

    # Restart after a crash: 5 s, 5 s, then 30 s; the count resets daily.
    & sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/5000/restart/30000 | Out-Null

    Start-Service -Name $ServiceName
    Say 'SEER Agent service started.'

    # ---- prove it works -------------------------------------------------------------

    Say ''
    & $Exe -config $ConfigPath check
    if ($LASTEXITCODE -ne 0) {
        Say ''
        Say "The service is installed but could not reach SEER yet. Its log: $DataDir\logs\agent.log"
    }

    Say ''
    if ($Response) {
        Say 'Response is installed but does nothing yet. In SEER, open this device and set response to'
        Say '"practice" (SEER reports what it would do) or "live".'
    }
    Say "To remove the agent: run this installer again with -Uninstall"
}
finally {
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $temp
}
