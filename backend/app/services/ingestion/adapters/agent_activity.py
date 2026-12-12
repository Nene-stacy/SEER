"""
What people and programs do on a server, as the SEER agent reports it:
logins, accounts and administrator rights, SSH keys, scheduled jobs,
startup files, key configuration files and web folders.

The agent sends facts (and, for files, a short cleaned excerpt). Deciding
what is suspicious happens here so rules improve without reinstalling
agents.
"""

import re
from typing import Any

from app.services import malware_hashes
from app.services.ingestion.adapters import windows_threats
from app.services.ingestion.base import NormalizedEvent, Signal, clean, to_int

ACTIVITY_TYPES = (
    "login_session",
    "account_change",
    "ssh_key_change",
    "persistence_change",
    "file_integrity_change",
)

# Ways a command line or script commonly looks when it is an attack.
SUSPICIOUS_COMMANDS = [
    re.compile(r"(curl|wget)\b[^\n|;]*\|\s*(sudo\s+)?(ba|da|z)?sh\b", re.I),
    re.compile(r"/dev/(tcp|udp)/", re.I),
    re.compile(r"\b(nc|ncat|netcat)\b[^\n]*\s-(e|c)\b", re.I),
    re.compile(r"\bmkfifo\b[^\n]*\b(nc|ncat|netcat)\b", re.I),
    re.compile(r"base64\s+(-d|--decode)", re.I),
    re.compile(r"\b(python[\d.]*|perl|ruby|php)\s+-[ce]\b[^\n]*socket", re.I),
    re.compile(r"\b(ba)?sh\s+-i\b", re.I),
    re.compile(r"chmod\s+(\+x|[0-7]*7[0-7]*)\s+/(tmp|dev/shm|var/tmp)/", re.I),
    re.compile(r"(^|[\s;&|(`])/(tmp|dev/shm|var/tmp)/[^\s;&|]+", re.I),
]

WEB_SHELL_PATTERNS = [
    re.compile(r"\beval\s*\(\s*(base64_decode|gzinflate|gzuncompress|str_rot13|\$_(GET|POST|REQUEST|COOKIE))", re.I),
    re.compile(r"\b(system|shell_exec|passthru|exec|popen|proc_open|assert)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)", re.I),
    re.compile(r"\$_(GET|POST|REQUEST|COOKIE)\s*\[[^\]]*\]\s*\(", re.I),
    re.compile(r"preg_replace\s*\(\s*['\"]/[^'\"]*/e", re.I),
    re.compile(r"Runtime\.getRuntime\(\)\.exec\s*\(\s*request\.getParameter", re.I),
    re.compile(r"\b(WScript\.Shell|cmd\.exe\s*/c)\b.*Request", re.I),
    re.compile(r"\b(os\.system|subprocess\.(call|Popen|run))\s*\([^)]*request\.", re.I),
]

UPLOAD_FOLDER_HINTS = ("upload", "/cache", "/tmp", "/images", "/img/", "/media", "/files", "/assets/", "/static/")

SSHD_WEAKENED = [
    re.compile(r"^\s*PermitRootLogin\s+yes\b", re.I | re.M),
    re.compile(r"^\s*PasswordAuthentication\s+yes\b", re.I | re.M),
    re.compile(r"^\s*PermitEmptyPasswords\s+yes\b", re.I | re.M),
    re.compile(r"^\s*AuthorizedKeysCommand\b", re.I | re.M),
]

NOPASSWD_ALL = re.compile(r"NOPASSWD\s*:\s*ALL\b", re.I)
NOPASSWD_ANY = re.compile(r"NOPASSWD", re.I)

ADMIN_GROUPS = {"sudo", "wheel", "admin", "root"}


def _matches(patterns: list[re.Pattern], text: str) -> bool:
    return any(pattern.search(text) for pattern in patterns)


def _text(data: dict, field: str) -> str:
    value = data.get(field)
    return value if isinstance(value, str) else ""


# ---------------------------------------------------------


def login_session(data: dict) -> NormalizedEvent:
    user = clean(data.get("user")) or "unknown"
    remote = clean(data.get("remote_ip"))
    tty = clean(data.get("tty")) or "?"

    if data.get("state") == "closed":
        return NormalizedEvent(
            event_type="session_closed", severity=1, action="logout", outcome="success",
            username=user, source_ip=remote,
            message=f"{user} logged out ({tty}{', from ' + remote if remote else ''}).",
        )

    event = NormalizedEvent(
        event_type="session_opened", severity=2, action="login", outcome="success",
        username=user, source_ip=remote, process_id=clean(data.get("pid")),
        message=f"{user} is logged in on {tty}" + (f" from {remote}" if remote else " at the console") + ".",
    )

    # Logging in directly as root over the network skips accountability.
    if user == "root" and remote:
        event.severity = 4
        event.signal = Signal(
            rule="access:root_remote_login",
            title=f"Direct root login from {remote}",
            severity=4,
            mitre_techniques=["T1078", "T1021.004"],
        )

    return event


def account_change(data: dict) -> NormalizedEvent:
    change = clean(data.get("change")) or "account_modified"
    user = clean(data.get("user"))
    group = clean(data.get("group"))
    can_log_in = bool(data.get("can_log_in"))

    event = NormalizedEvent(event_type="account_change", severity=2, action=change, username=user)

    if change == "root_account_added":
        event.severity = 5
        event.message = f"Account {user} has root rights (user ID 0), alongside the real root account."
        event.signal = Signal(
            rule="persistence:new_root_account",
            title=f"Account {user} was given root rights (user ID 0)",
            severity=5, mitre_techniques=["T1136.001", "T1098"],
        )

    elif change == "user_added":
        event.message = f"New account {user} was created" + (" and can log in." if can_log_in else " (cannot log in).")
        if can_log_in:
            event.severity = 4
            event.signal = Signal(
                rule="persistence:new_user",
                title=f"New account {user} that can log in",
                severity=4, mitre_techniques=["T1136.001"],
            )

    elif change == "shell_enabled":
        event.severity = 4
        event.message = f"Account {user} was changed so it can log in (it could not before)."
        event.signal = Signal(
            rule="persistence:account_shell_enabled",
            title=f"Account {user} can now log in",
            severity=4, mitre_techniques=["T1098"],
        )

    elif change == "admin_group_member_added":
        strong = (group or "") in ADMIN_GROUPS
        event.severity = 5 if strong else 4
        event.message = f"{user} was added to the administrator group {group}."
        event.signal = Signal(
            rule="privilege:admin_group_added",
            title=f"{user} was added to the {group} group",
            severity=event.severity, mitre_techniques=["T1098"],
        )

    elif change in ("sudoers_changed", "sudoers_removed"):
        rules = _text(data, "rules")
        path = clean(data.get("path")) or "sudoers"

        if change == "sudoers_removed":
            event.message = f"Sudo rules file {path} was removed."
        else:
            event.severity = 5 if NOPASSWD_ALL.search(rules) else 4 if NOPASSWD_ANY.search(rules) else 3
            event.message = f"Sudo rules in {path} changed."
            event.signal = Signal(
                rule="privilege:sudoers_changed",
                title=(
                    f"Sudo rules changed ({path})"
                    + (": passwordless administrator access was granted" if NOPASSWD_ALL.search(rules) else "")
                ),
                severity=event.severity, mitre_techniques=["T1548.003"],
            )

    elif change == "user_removed":
        event.message = f"Account {user} was removed."

    elif change == "admin_group_member_removed":
        event.severity = 1
        event.message = f"{user} was removed from the {group} group."

    else:
        event.message = f"Account {user} was modified."

    return event


def ssh_key_change(data: dict) -> NormalizedEvent:
    change = clean(data.get("change")) or "key_added"
    user = clean(data.get("user")) or "unknown"
    fingerprint = clean(data.get("fingerprint")) or "?"
    comment = clean(data.get("comment"))
    path = clean(data.get("path"))

    event = NormalizedEvent(event_type="ssh_key_change", action=change, username=user, severity=2)

    if change == "key_added":
        event.severity = 5 if user == "root" else 4
        event.message = (
            f"A new SSH key ({fingerprint}{', ' + comment if comment else ''}) can now log in as {user} "
            f"(listed in {path})."
        )
        event.signal = Signal(
            rule="persistence:ssh_key_added",
            title=f"New SSH key authorized for {user}",
            severity=event.severity, mitre_techniques=["T1098.004"],
        )
    else:
        event.severity = 1
        event.message = f"SSH key {fingerprint} no longer authorized for {user}."

    return event


# --- Windows persistence (the agent's Sysmon 11-13 / Autoruns equivalent) ---
#
# Installing software adds autoruns, services and tasks all the time, so what
# matters is where the program lives and how it is started. Ordinary installs
# (Program Files, Windows) are recorded without an alert.

WINDOWS_PERSISTENCE = {"registry_autorun", "windows_service", "scheduled_task", "startup_folder"}

WINDOWS_LABELS = {
    "registry_autorun": "Autorun registry entry",
    "windows_service": "Windows service",
    "scheduled_task": "Scheduled task",
    "startup_folder": "Startup folder item",
}

WINDOWS_TECHNIQUES = {
    "registry_autorun": "T1547.001",
    "windows_service": "T1543.003",
    "scheduled_task": "T1053.005",
    "startup_folder": "T1547.001",
}

# Places legitimate software essentially never changes. Any change is an alert.
WINDOWS_HIJACKS = [
    (re.compile(r"\\winlogon\\(shell|userinit)$", re.I),
     "Winlogon Shell/Userinit changed (runs at every sign-in)", "T1547.004"),
    (re.compile(r"\\appinit_dlls$", re.I),
     "AppInit_DLLs set (a DLL loaded into every program)", "T1546.010"),
    (re.compile(r"\\image file execution options\\[^\\]+\\debugger$", re.I),
     "Program hijacked through Image File Execution Options", "T1546.012"),
    (re.compile(r"\\session manager\\bootexecute$", re.I),
     "BootExecute changed (runs before Windows starts)", "T1547.001"),
]

# Folders legitimate software does not run from.
WINDOWS_ABUSED_FOLDER = re.compile(
    r"\\(users\\public|\$recycle\.bin|perflogs|appdata\\local\\temp|windows\\temp|downloads)\\", re.I,
)
# Per-user and shared data folders: legitimate for some apps, worth a look.
WINDOWS_USER_FOLDER = re.compile(r"\\(appdata|programdata)\\", re.I)
WINDOWS_MICROSOFT_DATA = re.compile(r"\\programdata\\microsoft\\", re.I)


def _windows_persistence(data: dict) -> NormalizedEvent:
    category = clean(data.get("category")) or "unknown"
    change = clean(data.get("change")) or "modified"
    path = clean(data.get("path")) or "?"
    command = clean(data.get("command")) or ""
    location = clean(data.get("target")) or command or path
    label = WINDOWS_LABELS.get(category, "Startup item")
    technique = WINDOWS_TECHNIQUES.get(category, "T1547")

    event = NormalizedEvent(
        event_type="persistence_change", severity=2, action=change,
        process_command_line=command or None,
        message=f"{label} {change}: {path}" + (f" -> {command}" if command else ""),
    )

    if change == "removed":
        event.severity = 1
        return event

    def flag(rule, title, severity, techniques):
        event.severity = severity
        event.signal = Signal(rule=rule, title=title, severity=severity, mitre_techniques=techniques)
        return event

    # 1. What it runs: an encoded PowerShell, mshta from the web, ...
    found = windows_threats.inspect_process(command, command, None, None) if command else None
    if found is not None:
        return flag("persistence:suspicious_command",
                    f"{label} set to run a suspicious command: {command[:160]}",
                    max(found.severity, 4), [technique, *found.mitre_techniques])

    # 2. Places only an attacker changes.
    if category == "registry_autorun":
        for pattern, title, hijack in WINDOWS_HIJACKS:
            if pattern.search(path):
                return flag("persistence:system_hijack", f"{title}: {command[:160]}", 5, [hijack])

    # 3. Where the program lives.
    if WINDOWS_ABUSED_FOLDER.search(location):
        return flag("persistence:autorun_from_abused_folder",
                    f"{label} {change} to start {location} automatically", 4, [technique])

    if category == "startup_folder":
        shortcut = path.lower().endswith(".lnk")
        return flag("persistence:startup_folder",
                    f"{'Shortcut' if shortcut else 'Program'} placed in a Startup folder: {path}",
                    3 if shortcut else 4, [technique])

    if WINDOWS_USER_FOLDER.search(location) and not WINDOWS_MICROSOFT_DATA.search(location):
        # A service has no business running from a user's folder.
        severity = 4 if category == "windows_service" else 3
        return flag("persistence:new_autorun",
                    f"{label} {change} to start {location} automatically", severity, [technique])

    return event


def _windows_dropped(data: dict) -> NormalizedEvent:
    change = clean(data.get("change")) or "added"
    path = clean(data.get("path")) or "?"

    event = NormalizedEvent(
        event_type="file_integrity_change", severity=2, action=change,
        message=f"Executable {path} was {change}.",
    )
    if change == "removed":
        event.severity = 1
        return event

    found = windows_threats.inspect_file(path, None, None)
    if found is not None:
        event.severity = found.severity
        event.signal = found
    return event


def persistence_change(data: dict) -> NormalizedEvent:
    if data.get("platform") == "windows" and data.get("category") in WINDOWS_PERSISTENCE:
        return _windows_persistence(data)

    category = clean(data.get("category")) or "unknown"
    change = clean(data.get("change")) or "modified"
    path = clean(data.get("path")) or "?"
    snippet = _text(data, "snippet")

    event = NormalizedEvent(
        event_type="persistence_change", severity=2, action=change,
        message=f"{category} startup/schedule file {path} was {change}.",
    )

    technique = {
        "cron": "T1053.003", "systemd": "T1543.002", "init": "T1037.004",
        "preload": "T1574.006", "shell": "T1546.004",
    }.get(category, "T1053")

    if change == "removed":
        event.severity = 3 if category == "preload" else 1
        return event

    if category == "preload":
        event.severity = 5
        event.signal = Signal(
            rule="persistence:ld_preload",
            title=f"Program-loading file {path} was {change} (a rootkit technique)",
            severity=5, mitre_techniques=[technique],
        )
        return event

    if _matches(SUSPICIOUS_COMMANDS, snippet):
        event.severity = 5
        event.signal = Signal(
            rule="persistence:suspicious_job",
            title=f"Suspicious command in {category} file {path}",
            severity=5, mitre_techniques=[technique, "T1059.004"],
        )
        return event

    user_unit = category == "systemd" and "/.config/systemd/user/" in path

    if category == "cron" or category == "init" and path.endswith("rc.local") or user_unit:
        event.severity = 3 if not user_unit else 4
        event.signal = Signal(
            rule="persistence:new_scheduled_job",
            title=f"Scheduled or startup job {change}: {path}",
            severity=event.severity, mitre_techniques=[technique],
        )

    return event


def file_integrity_change(data: dict) -> NormalizedEvent:
    if data.get("platform") == "windows" and data.get("category") == "dropped_executable":
        return _windows_dropped(data)

    category = clean(data.get("category")) or "unknown"
    change = clean(data.get("change")) or "modified"
    path = clean(data.get("path")) or "?"
    snippet = _text(data, "snippet")

    event = NormalizedEvent(
        event_type="file_integrity_change", severity=2, action=change,
        message=f"File {path} ({category}) was {change}.",
    )

    if category == "web":
        if change == "removed":
            event.severity = 1
            return event

        if _matches(WEB_SHELL_PATTERNS, snippet):
            event.severity = 5
            event.signal = Signal(
                rule="integrity:web_shell",
                title=f"Possible web shell {change}: {path}",
                severity=5, mitre_techniques=["T1505.003"],
            )
        elif change == "added" and any(hint in path.lower() for hint in UPLOAD_FOLDER_HINTS):
            event.severity = 4
            event.signal = Signal(
                rule="integrity:script_in_upload_folder",
                title=f"New script appeared where only data should be: {path}",
                severity=4, mitre_techniques=["T1505.003"],
            )
        return event

    if change == "removed":
        event.severity = 3
        return event

    if category == "sshd":
        weakened = _matches(SSHD_WEAKENED, snippet)
        event.severity = 4 if weakened else 3
        event.signal = Signal(
            rule="integrity:ssh_config_weakened" if weakened else "integrity:critical_file_changed",
            title=(
                f"SSH server settings were weakened ({path})" if weakened
                else f"SSH server configuration changed ({path})"
            ),
            severity=event.severity, mitre_techniques=["T1556", "T1021.004"],
        )
        return event

    event.severity = 3
    event.signal = Signal(
        rule="integrity:critical_file_changed",
        title=f"Security-relevant file {change}: {path}",
        severity=3, mitre_techniques=["T1565.001"],
    )
    return event


def _with_malware_check(handler, what: str):
    """Whatever else a change means, a known-malware fingerprint is critical."""

    def run(data: dict) -> NormalizedEvent:
        event = handler(data)

        if data.get("sha256") and data.get("change") != "removed":
            match = malware_hashes.lookup(data.get("sha256"))
            if match is not None:
                where = clean(data.get("target")) or clean(data.get("path")) or "a file"
                event.severity = 5
                event.signal = malware_hashes.signal_for(match, f"{what}: {where}")

        return event

    return run


HANDLERS = {
    "login_session": login_session,
    "account_change": account_change,
    "ssh_key_change": ssh_key_change,
    "persistence_change": _with_malware_check(persistence_change, "set to start automatically"),
    "file_integrity_change": _with_malware_check(file_integrity_change, "found on disk"),
}
