# SEER agent

A small program (Go, standard library only) installed on the machines SEER
protects, **Linux servers and Windows machines alike**. One codebase, built
for both. On Linux it:

- reads the server's authentication log and any Nginx / Apache access logs,
- sends the lines to SEER with its own device key,
- sends a heartbeat every 30 seconds (the proof that the agent is alive),
- reports the installed software (dpkg or rpm) every 6 hours,
- watches the network and the server's accounts and startup jobs (see below).

On Windows it reads the Event Log instead; see [Windows](#windows).

It runs as its own unprivileged user under a hardened systemd unit. It only
acts on the machine if response is installed and switched on (see
[Automated response](#automated-response-optional)), and then only on
commands signed by SEER.

    cd backend/agent
    go vet ./... && go test -race ./...
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o seer-agent .
    GOOS=windows GOARCH=amd64 go vet . && GOOS=windows go build -o seer-agent.exe .

The Docker build compiles Linux and Windows programs for amd64 and arm64, and
the SEER server hands them out at `/api/v1/agent/download/<target>`
(`linux-amd64`, `linux-arm64`, `windows-amd64`, `windows-arm64`) together
with `/api/v1/agent/install.sh` and `/api/v1/agent/install.ps1`.

## Windows

The Windows agent works like Wazuh's: one service that collects events,
reports inventory and, if enabled, carries out response.

**What it reads.** The Windows Event Log, through Windows' own API: Security
(logons, failed logons, process creation, new accounts, group changes,
services, scheduled tasks, log clearing), System (new services, log
clearing), PowerShell (script blocks: the code that actually ran, after any
`-EncodedCommand` is decoded), Windows Defender (malware found, removal
failed, protection switched off, exclusions added) and Sysmon, if it is
installed. Only the event IDs SEER's detections use are sent, so a busy
server does not flood SEER. It resumes exactly where SEER last confirmed
receipt, so a restart or an outage neither loses nor repeats events, and it
notices a log being cleared. `event_channels` in the config replaces the
default channels; `from_beginning` sends existing history on first start.

**No Sysmon needed.** SEER's checks for malicious PowerShell, credential
dumping, ransomware behaviour and living-off-the-land tools read Security
event 4688 (process created) and PowerShell 4104 as well as Sysmon. The
installer switches on the auditing that produces them.

**Install** (elevated PowerShell; save `install.ps1` from
`https://SEER/api/v1/agent/install.ps1` first):

    powershell -ExecutionPolicy Bypass -File .\install.ps1 `
        -ServerUrl https://seer.yourcompany.com -Key <device key> -Response

`-Response` enables response, `-Protect "10.0.0.0/8,203.0.113.5"` lists
addresses never to block, `-CAFile root.crt` trusts SEER's own certificate
authority, `-NoAuditPolicy` leaves Windows auditing alone, `-Uninstall`
removes everything (lifting SEER's blocks and locks first). The installer
checks the download's SHA-256, keeps the device key in `C:\ProgramData\SEER`
(SYSTEM and Administrators only), installs the "SEER Agent" service with
restart-on-failure, and ends with a connection check. Logs go to
`C:\ProgramData\SEER\logs\agent.log`.

**Response on Windows.** The same three actions and the same safety rules
as Linux:

- *block an IP*: two Windows Firewall rules of SEER's own
  (`SEER-BLOCK-<ip>` in, `SEER-BLOCK-OUT-<ip>` out). SEER refuses to report a
  block when every firewall profile is off, because the rule would do nothing.
- *lock an account*: `net user <name> /active:no`, for local accounts only.
  Built-in accounts (RID below 1000: Administrator, Guest, ...) and protected
  users are never locked, and unlocking restores the account's previous
  state, so SEER never switches on an account an administrator turned off.
  Domain accounts are managed in Active Directory, not by the agent.
- *sign a user out*: the agent reads the user's sessions from Windows at the
  moment it acts (`query user`) and signs out only those.

Windows has no unprivileged/root split to mirror, because reading the
Security log already requires LocalSystem, so the helper runs inside the
service, as Wazuh's does. What keeps it safe is unchanged: every command must
carry SEER's signature for this device and organization, expire within
minutes, run only once, and pass the protected-target checks, and blocks and
locks undo themselves when their time is up.

**Standalone: no Sysmon, no Wazuh.** Beyond the Event Log, the agent watches
for itself what those tools would otherwise provide:

| What | Replaces | How |
|---|---|---|
| Network watch | Sysmon event 3 | which program (path, command line, account, SHA-256) talks to whom, new listening ports, the gateway's hardware address (ARP spoofing). Windows' own connection tables, every 10 seconds. |
| Persistence watch | Sysmon 11/12/13, Wazuh FIM, Autoruns | Run/RunOnce keys (machine and every signed-in user), Winlogon, AppInit_DLLs, Image File Execution Options hijacks, BootExecute, services, scheduled tasks, Startup folders, executables in `Users\Public` and `PerfLogs`, the hosts file. Every minute, against a saved baseline, so a change made while the agent was stopped is still caught. |
| Malware fingerprints | Wazuh + VirusTotal | the SHA-256 of every new autorun, task, service, Startup item, dropped executable and network-using program is checked against your own list (`SEER_MALWARE_HASHES`) and, with a free abuse.ch key (`SEER_ABUSECH_AUTH_KEY`), MalwareBazaar. Only fingerprints leave the server. |
| Security posture | Wazuh SCA | Defender off or out of date, firewall off, SMBv1, Remote Desktop without NLA, UAC off, Guest enabled, saved autologon password, WDigest plain-text passwords, LSA protection, LLMNR, BitLocker. Reported every 6 hours with the inventory; each weak setting is a finding on the Vulnerabilities page with the fix, and closes itself once fixed. |

Detections are graded so a company without a security team is not buried:
a program installed the normal way (Program Files, Windows) is recorded
without an alert, while the same autorun pointing into Temp or Public, a
Windows tool attackers abuse calling the internet, or a known-malware
fingerprint is.

**Limits.** Auditing set by a domain Group Policy overrides what the
installer turns on. Only signed-in users' registry autoruns are visible
(a user who is not signed in has no loaded registry hive). Short-lived
network connections that open and close between two 10-second looks are
missed; Sysmon, where installed, still adds those and image-load events.

## Network watching (Linux)

Every 10 seconds the agent reads the kernel's own tables (`/proc/net/*`)
and reports facts only; SEER's server decides what is suspicious:

- a **new listening port** (services already running when the agent is
  installed are learned silently, not reported),
- **outbound connections**, once per program and destination every 6 hours
  (connections that never completed are reported as "attempt"),
- a change of the **default gateway's hardware address** (a sign of
  a man-in-the-middle attack on the local network).

Limits: at most 100 observations a minute; anything dropped is counted and
shown in SEER. Command lines are cleaned of passwords and tokens before
they leave the server.

Set `"network_monitoring": false` in the config to switch network watching off.

## Activity and persistence watching (Linux)

The agent also reports (facts only; SEER's server decides what is suspicious):

- **logins**: who is logged in, from where, and when sessions end (needs the
  system's login records, `/var/run/utmp`; SSH sessions only count when a
  terminal is allocated),
- **accounts**: new or removed users, accounts given root rights (user ID 0),
  accounts that can suddenly log in, changes to administrator groups
  (sudo, wheel, admin, docker, lxd ...) and to the sudo rules,
- **SSH keys**: keys added to or removed from `authorized_keys` files (only the
  fingerprint is sent, never the key),
- **scheduled and startup jobs**: cron, systemd units, `rc.local`, `init.d`,
  `/etc/ld.so.preload`, shell startup files,
- **key configuration files**: SSH server settings, PAM, `/etc/hosts`,
- **web folders** (`/var/www`, `/srv/www`, nginx's default folder, plus
  `watch_web_paths` in the config): new or changed scripts, to catch web shells.

Anything already on the server when the agent is installed is learned as the
starting point and is not reported; only changes after that are. File excerpts
sent to SEER have passwords and tokens removed. Set `"activity_monitoring":
false` to switch this off.

## Full visibility (optional)

Without extra rights the agent can read what any user can read. It cannot see
root's SSH keys, the sudo rules, the cron spool, or other users' programs. SEER
shows this honestly as "partial" coverage in the dashboard. To close the gaps,
install with `SEER_FULL_VISIBILITY=1`. That adds one file,
`/etc/systemd/system/seer-agent.service.d/attribution.conf`, giving the agent
two read-only rights (`CAP_SYS_PTRACE`, `CAP_DAC_READ_SEARCH`). It lets the agent
name the program behind a connection, and see whether it runs from /tmp. Delete
the file and restart the service to go back.

Positions in each log file are saved only after SEER confirms the lines, so
restarts, outages and log rotation lose nothing, and every line carries a
unique ID so SEER never stores a re-sent line twice.

Known limits (version 0.1.0): Linux only; logs must be files (rsyslog writes
them on Ubuntu/Debian/RHEL; journald-only systems need rsyslog installed);
no local blocking yet.

## Automated response (optional)

Install with `SEER_RESPONSE=1` (on Windows the response helper is part of the
service) and SEER can act on the machine, not only watch it. The list of things
it can do is fixed, and each change has an opposite that SEER can send to undo it:

| Action | Undo | What it does |
|---|---|---|
| Block an address | Unblock | Firewall rule in both directions, for a set time |
| Lock an account | Unlock | Disables sign-in, for a set time |
| End a session | (none) | Signs a user out / ends a login |
| End a program | (none) | Ends **only** the program from the alert: the agent checks its SHA-256 fingerprint (or path) right before acting, so a reused process ID never ends the wrong program. With a fingerprint, every running copy is ended. Windows' own processes and security software are always refused. |
| Quarantine a file | Restore | Moves the file into a folder only SYSTEM/root can open, after checking its fingerprint still matches. Windows' folder (except Temp), `/usr`, `/boot` and system files are refused. |
| Remove persistence | Restore | Deletes a Run-key value (Winlogon, AppInit and BootExecute values are reset to the Windows default instead), disables a service, deletes a scheduled task after saving its definition, or quarantines a Startup item, cron file, systemd unit or web shell. Windows' own tasks and essential services are refused. |
| Isolate the machine | Release | Cuts it off from everything except SEER, its DNS servers and its gateway, using Windows Firewall, iptables or nftables rules of SEER's own. Always needs approval, lifts itself after the set time (4 hours by default). |

There is no way to send SEER's agent a shell command.

SEER's built-in playbooks decide which of these run when. Blocking, ending a
known-malicious program and quarantining its file run by themselves;
removing autoruns, locking accounts and isolation wait for one click.

### How it is kept safe

- **Two programs, not one.** The normal agent has no special rights; it only
  carries messages. A small second program, `seer-agent responder`, runs as root
  and is the only part that touches the firewall or accounts. It listens on a
  local socket (`/run/seer-responder/responder.sock`) that only root and the
  agent's own user can open.
- **Signed commands.** Every command is signed by SEER. The root helper checks the
  signature itself, so a stolen device key or a taken-over agent cannot forge one.
  A command names one server, expires after ten minutes and runs once.
- **Server-side protection.** The helper refuses to block this server's own
  addresses, its gateway, its DNS server, SEER's address or anything in
  `SEER_PROTECT`. It never locks root or system accounts (user ID below 1000) and
  only unlocks accounts SEER locked itself.
- **Everything ends by itself.** Blocks and locks have a time limit (one hour by
  default, one week at most) and are lifted automatically. After a reboot the
  helper puts back the blocks that should still be active.
- **People stay in charge.** An administrator chooses the mode per server in the
  dashboard: *off* (default), *practice* (shows what would happen, changes
  nothing) or *live*. Someone other than the requester must approve each action
  unless an organization policy allows automatic execution. Limits: 30 commands per
  hour and 50 active blocks per server.

### Install options

| Variable | Meaning |
|---|---|
| `SEER_RESPONSE=1` | Install the root helper and its service. |
| `SEER_PROTECT="203.0.113.0/24, 198.51.100.9"` | Extra addresses and networks that must never be blocked (for example your office). |

### If something goes wrong

`sudo seer-agent responder-reset` (on Windows, `seer-agent.exe responder-reset`
as administrator) removes every block, unlocks every account SEER locked and
lifts isolation. It works without contacting SEER. Uninstalling runs it first.
Quarantined files and removed autoruns are deliberately left out (putting
malware back is not what a kill switch is for); restore them one by one from
SEER's Response page.

Linux machines installed before this version need the install command run
again, so the response helper's service may reach the folders malware is found
in (`/tmp`, `/home`, `/var/www`, ...).

### What was tested for real

Blocking (a connection from the blocked address timed out, then worked again after
undo), locking (account disabled, key login prevented, original expiry restored),
ending a live SSH session, expiry, the kill switch and refusal of protected
targets. Not yet tested: Red Hat family systems and a run under a real systemd.
