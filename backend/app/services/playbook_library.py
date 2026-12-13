"""
SEER's built-in playbook library.

A company without a security team should not have to write its own
playbooks before SEER can protect it. These cover the attacks SEER detects,
each mapped to MITRE ATT&CK (what the attacker is doing) and, for attacks
on web applications, the OWASP Top 10:2025 (which weakness they target).
Every organization gets them switched on. An administrator can change any
of them, switch one off, delete it, or add playbooks of their own; a
playbook they write always takes precedence over the library's.

How the steps are chosen:

* Unattended only where a wrong guess costs little and the action is
  limited to exactly what the alert names: blocking an address for an hour,
  ending a program whose fingerprint matches, quarantining a file (which can
  be restored). These are what stop an attack in its first minutes.
* Everything that could disrupt a legitimate user waits for one click:
  removing an autorun, locking an account, ending a program that could be
  an admin tool, and isolating a machine.
* Containment comes first, then an incident is opened so there is one
  record of what happened and what SEER did, and approval steps come last
  so they never hold up the automatic ones.
* Containment steps continue on failure: an alert from a firewall has no
  agent to act on, and the run should still open the incident.

Matching. A library playbook names the detection rules it answers
(match_rules, "*" wildcards allowed) and the ATT&CK techniques it covers
(match_techniques, so a future detection of the same technique is covered
without a new playbook). When several match, the most specific wins: an
exact rule name, then a wildcard, then a technique. A rule's own playbook
(rule_name equal to the alert's rule) beats all of these, and the
catch-all ("*") runs only when nothing else matched.
"""

from __future__ import annotations

import re

from dataclasses import dataclass, field

from sqlalchemy.orm import Session

from app.models.organization import Organization
from app.models.playbook import Playbook
from app.services.audit import record_audit

# Raise when templates are added. Each organization records the version it
# has, so a new template is installed once and a deleted one stays deleted.
LIBRARY_VERSION = 1


def step(action: str, auto: bool = False, keep_going: bool = True, **parameters) -> dict:
    return {
        "action": action,
        "parameters": parameters,
        "continue_on_failure": keep_going,
        "auto_execute": auto,
    }


INCIDENT = step("create_incident", keep_going=True)


@dataclass(frozen=True)
class Template:
    key: str
    name: str
    description: str
    minimum_severity: int
    steps: list[dict]
    match_rules: list[str] = field(default_factory=list)
    match_techniques: list[str] = field(default_factory=list)
    # Shown on the playbook so people can see what it answers.
    tactics: list[str] = field(default_factory=list)
    mitre: list[tuple[str, str]] = field(default_factory=list)
    owasp: list[tuple[str, str]] = field(default_factory=list)
    verify_minutes: int = 10
    catch_all: bool = False
    since: int = 1

    def frameworks(self) -> dict:
        return {
            "tactics": list(self.tactics),
            "mitre": [{"id": id_, "name": name} for id_, name in self.mitre],
            "owasp": [{"id": id_, "name": name} for id_, name in self.owasp],
        }


TEMPLATES: list[Template] = [
    Template(
        key="known-malware",
        name="Known malware: stop it and quarantine it",
        description=(
            "A program whose fingerprint is known malware (MalwareBazaar, your own list, "
            "or Defender failing to remove it). SEER ends every copy of it, moves the file "
            "into quarantine, blocks the address it was talking to, opens an incident, and "
            "asks before removing whatever starts it automatically."
        ),
        minimum_severity=5,
        match_rules=["malware:known_hash", "endpoint:malware", "defender_remediation_failed"],
        tactics=["Execution", "Command and Control"],
        mitre=[("T1204.002", "User Execution: Malicious File"), ("T1105", "Ingress Tool Transfer")],
        steps=[
            step("agent_kill_process", auto=True),
            step("agent_quarantine_file", auto=True),
            step("agent_block_ip", auto=True, duration_seconds=24 * 3600),
            INCIDENT,
            step("agent_remove_persistence"),
        ],
        verify_minutes=15,
    ),
    Template(
        key="remote-shell",
        name="Remote shell: cut the connection and end the shell",
        description=(
            "A command shell wired to another machine (reverse shell) or listening for one "
            "(bind shell): someone is typing commands on this machine. SEER blocks the address, "
            "ends the shell and opens an incident."
        ),
        minimum_severity=4,
        match_rules=["endpoint:reverse_shell", "endpoint:suspicious_listener", "reverse_shell_tool"],
        tactics=["Execution", "Command and Control"],
        mitre=[("T1059", "Command and Scripting Interpreter"), ("T1571", "Non-Standard Port")],
        steps=[
            step("agent_block_ip", auto=True, duration_seconds=24 * 3600),
            step("agent_kill_process", auto=True),
            INCIDENT,
        ],
    ),
    Template(
        key="unusual-outbound",
        name="Program calling out from an unusual place",
        description=(
            "A program in Temp or Public, a Windows tool attackers abuse, or hidden PowerShell "
            "talking to the internet: often malware fetching its next stage or reporting home. "
            "SEER blocks the address at once; ending the program and quarantining it wait for "
            "approval, because an installer or admin script can look the same."
        ),
        minimum_severity=4,
        match_rules=[
            "endpoint:temp_program_network", "endpoint:lolbin_network",
            "endpoint:powershell_network", "powershell_download_cradle",
        ],
        match_techniques=["T1071", "T1105", "T1218"],
        tactics=["Command and Control", "Defense Evasion"],
        mitre=[
            ("T1071", "Application Layer Protocol"),
            ("T1105", "Ingress Tool Transfer"),
            ("T1218", "System Binary Proxy Execution"),
        ],
        steps=[
            step("agent_block_ip", auto=True),
            INCIDENT,
            step("agent_kill_process"),
            step("agent_quarantine_file"),
        ],
    ),
    Template(
        key="suspicious-execution",
        name="Suspicious program run: Office macros, encoded PowerShell, remote execution",
        description=(
            "Word or Excel starting a shell, encoded or hidden PowerShell, WMIC or PsExec "
            "running commands, or a program disguised as a Windows file. SEER opens an "
            "incident and asks before ending the program."
        ),
        minimum_severity=4,
        match_rules=[
            "office_spawned_shell", "encoded_powershell", "hidden_powershell", "obfuscated_powershell",
            "wmic_exec", "psexec_exec", "masqueraded_file_dropped", "suspicious_file_drop",
        ],
        match_techniques=["T1059", "T1047", "T1569", "T1036"],
        tactics=["Execution", "Lateral Movement", "Defense Evasion"],
        mitre=[
            ("T1566.001", "Phishing: Spearphishing Attachment"),
            ("T1059.001", "Command and Scripting Interpreter: PowerShell"),
            ("T1047", "Windows Management Instrumentation"),
            ("T1569.002", "System Services: Service Execution"),
            ("T1036", "Masquerading"),
        ],
        steps=[INCIDENT, step("agent_kill_process")],
    ),
    Template(
        key="credential-theft",
        name="Password theft: stop the tool and contain the machine",
        description=(
            "Mimikatz, an LSASS memory dump, or the SAM or Active Directory database being "
            "copied: the attacker is collecting passwords to move to other machines. SEER ends "
            "the tool, opens an incident and asks to isolate the machine. Change the passwords "
            "of everyone who signed in to it."
        ),
        minimum_severity=5,
        match_rules=["credential_dumping_tool", "lsass_dump", "lsass_access", "sam_hive_dump", "ntds_extraction"],
        match_techniques=["T1003"],
        tactics=["Credential Access"],
        mitre=[
            ("T1003.001", "OS Credential Dumping: LSASS Memory"),
            ("T1003.002", "OS Credential Dumping: Security Account Manager"),
            ("T1003.003", "OS Credential Dumping: NTDS"),
        ],
        steps=[
            step("agent_kill_process", auto=True),
            INCIDENT,
            step("agent_isolate_host", duration_seconds=8 * 3600),
        ],
        verify_minutes=15,
    ),
    Template(
        key="ransomware",
        name="Ransomware: stop it and isolate the machine",
        description=(
            "Shadow copies or backups deleted, recovery switched off, or files being encrypted: "
            "the last steps before (or during) ransomware. SEER ends the program, opens an "
            "incident and asks to isolate the machine so it cannot reach file shares or other "
            "computers. Approve the isolation quickly."
        ),
        minimum_severity=5,
        match_rules=[
            "endpoint:ransomware", "shadow_copy_deletion", "backup_deletion",
            "recovery_disabled", "usn_journal_deleted",
        ],
        match_techniques=["T1486", "T1490"],
        tactics=["Impact"],
        mitre=[("T1486", "Data Encrypted for Impact"), ("T1490", "Inhibit System Recovery")],
        steps=[
            step("agent_kill_process", auto=True),
            INCIDENT,
            step("agent_isolate_host", duration_seconds=8 * 3600),
        ],
        verify_minutes=15,
    ),
    Template(
        key="persistence",
        name="Something set itself to start automatically",
        description=(
            "A new Run key, scheduled task, service, Startup item, cron job, systemd unit or "
            "LD_PRELOAD entry that points somewhere suspicious. SEER opens an incident and asks "
            "before quarantining the program and removing the autorun. Both can be restored "
            "from SEER if it turns out to be legitimate."
        ),
        minimum_severity=4,
        match_rules=[
            "persistence:new_autorun", "persistence:autorun_from_abused_folder", "persistence:startup_folder",
            "persistence:system_hijack", "persistence:suspicious_command", "persistence:new_scheduled_job",
            "persistence:suspicious_job", "persistence:ld_preload", "scheduled_task_created",
            "service_created_cli", "run_key_set_cli", "startup_folder_payload",
        ],
        match_techniques=["T1547", "T1053", "T1543", "T1546", "T1037", "T1574"],
        tactics=["Persistence", "Privilege Escalation"],
        mitre=[
            ("T1547.001", "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder"),
            ("T1053.005", "Scheduled Task/Job: Scheduled Task"),
            ("T1543.003", "Create or Modify System Process: Windows Service"),
            ("T1546.012", "Event Triggered Execution: Image File Execution Options Injection"),
            ("T1053.003", "Scheduled Task/Job: Cron"),
            ("T1574.006", "Hijack Execution Flow: Dynamic Linker Hijacking"),
        ],
        steps=[INCIDENT, step("agent_quarantine_file"), step("agent_remove_persistence")],
    ),
    Template(
        key="new-privileged-account",
        name="New administrator or backdoor account",
        description=(
            "An account added to Administrators or sudo, a new root-level account, a shell "
            "enabled for a service account, or a new SSH key: a way back in for an attacker. "
            "SEER opens an incident and asks before locking the account."
        ),
        minimum_severity=4,
        match_rules=[
            "persistence:new_root_account", "persistence:new_user", "persistence:account_shell_enabled",
            "persistence:ssh_key_added", "privilege:admin_group_added", "privileged_group_added",
            "privilege:sudoers_changed",
        ],
        match_techniques=["T1136", "T1098"],
        tactics=["Persistence", "Privilege Escalation"],
        mitre=[
            ("T1136", "Create Account"),
            ("T1098", "Account Manipulation"),
            ("T1098.004", "Account Manipulation: SSH Authorized Keys"),
        ],
        steps=[INCIDENT, step("agent_lock_account")],
    ),
    Template(
        key="defense-evasion",
        name="Security switched off or logs wiped",
        description=(
            "Defender disabled or given an exclusion, security tools tampered with, event logs "
            "cleared, or PowerShell's malware scanning bypassed: someone is hiding what they do "
            "next. SEER opens an incident and asks before ending the program responsible."
        ),
        minimum_severity=4,
        match_rules=[
            "defender_protection_disabled", "defender_exclusion_added", "security_tool_tampering",
            "event_log_cleared", "event_log_cleared_cli", "security_log_cleared", "amsi_bypass",
            "reflective_load",
        ],
        match_techniques=["T1562", "T1070", "T1620"],
        tactics=["Defense Evasion"],
        mitre=[
            ("T1562.001", "Impair Defenses: Disable or Modify Tools"),
            ("T1070.001", "Indicator Removal: Clear Windows Event Logs"),
            ("T1620", "Reflective Code Loading"),
        ],
        owasp=[("A09:2025", "Security Logging and Alerting Failures")],
        steps=[INCIDENT, step("agent_kill_process")],
    ),
    Template(
        key="brute-force",
        name="Password guessing: block the address",
        description=(
            "Many failed sign-ins from one address. SEER blocks it on the targeted machine "
            "for an hour."
        ),
        minimum_severity=3,
        match_rules=["repeated_failed_logins"],
        match_techniques=["T1110"],
        tactics=["Credential Access"],
        mitre=[("T1110", "Brute Force")],
        owasp=[("A07:2025", "Authentication Failures")],
        steps=[step("agent_block_ip", auto=True, duration_seconds=3600)],
    ),
    Template(
        key="account-takeover",
        name="Possible account takeover: cut the attacker off",
        description=(
            "Failed sign-ins followed by a successful one from the same address, or root "
            "signing in over the network. SEER blocks the address, ends the session, opens an "
            "incident and asks before locking the account. Change its password."
        ),
        minimum_severity=4,
        match_rules=["failed_logins_followed_by_success", "access:root_remote_login"],
        match_techniques=["T1078"],
        tactics=["Initial Access", "Credential Access"],
        mitre=[("T1078", "Valid Accounts"), ("T1110", "Brute Force")],
        owasp=[("A07:2025", "Authentication Failures")],
        steps=[
            step("agent_block_ip", auto=True, duration_seconds=24 * 3600),
            step("agent_end_session", auto=True),
            INCIDENT,
            step("agent_lock_account"),
        ],
    ),
    Template(
        key="web-attack",
        name="Attack on a web application: block the attacker",
        description=(
            "SQL injection, command injection, path traversal, cross-site scripting, Log4Shell "
            "or a vulnerability scanner against a website SEER watches. SEER blocks the address "
            "on the web server and opens an incident."
        ),
        minimum_severity=4,
        match_rules=[
            "web:sql_injection", "web:command_injection", "web:log4shell", "web:path_traversal",
            "web:xss", "web:scanner",
        ],
        tactics=["Initial Access", "Reconnaissance"],
        mitre=[
            ("T1190", "Exploit Public-Facing Application"),
            ("T1595.002", "Active Scanning: Vulnerability Scanning"),
        ],
        owasp=[
            ("A05:2025", "Injection"),
            ("A01:2025", "Broken Access Control"),
            ("A03:2025", "Software Supply Chain Failures"),
            ("A02:2025", "Security Misconfiguration"),
        ],
        steps=[step("agent_block_ip", auto=True, duration_seconds=6 * 3600), INCIDENT],
    ),
    Template(
        key="web-shell",
        name="Web shell planted on a server",
        description=(
            "A script that lets an attacker run commands through a website, or a script "
            "appearing in a folder meant only for uploads. SEER opens an incident and asks "
            "before moving the file into quarantine. Then find how it got there: usually an "
            "upload form that accepts scripts, or an unpatched plugin."
        ),
        minimum_severity=4,
        match_rules=["integrity:web_shell", "integrity:script_in_upload_folder"],
        match_techniques=["T1505"],
        tactics=["Persistence"],
        mitre=[("T1505.003", "Server Software Component: Web Shell")],
        owasp=[("A06:2025", "Insecure Design"), ("A05:2025", "Injection")],
        steps=[INCIDENT, step("agent_remove_persistence")],
    ),
    Template(
        key="network-intrusion",
        name="Intrusion attempt or port scan",
        description=(
            "A firewall or IPS saw an exploit attempt, or one address probed many ports. "
            "SEER blocks the address where an agent can and opens an incident."
        ),
        minimum_severity=4,
        match_rules=["ips:*", "port_scan"],
        match_techniques=["T1046", "T1595"],
        tactics=["Reconnaissance", "Initial Access"],
        mitre=[("T1046", "Network Service Discovery"), ("T1190", "Exploit Public-Facing Application")],
        steps=[step("agent_block_ip", auto=True, duration_seconds=6 * 3600), INCIDENT],
    ),
    Template(
        key="vulnerability-under-attack",
        name="A known weakness is being attacked",
        description=(
            "Someone is attacking a vulnerability SEER's scanner already found on this machine. "
            "SEER blocks the address and opens an incident. Patch it now: this is no longer "
            "theoretical."
        ),
        minimum_severity=4,
        match_rules=["vulnerability_under_attack"],
        match_techniques=["T1190"],
        tactics=["Initial Access"],
        mitre=[("T1190", "Exploit Public-Facing Application")],
        owasp=[("A03:2025", "Software Supply Chain Failures")],
        steps=[step("agent_block_ip", auto=True, duration_seconds=24 * 3600), INCIDENT],
    ),
    Template(
        key="man-in-the-middle",
        name="Someone is intercepting network traffic",
        description=(
            "The gateway's hardware address changed, DNS answers were spoofed, a rogue DHCP "
            "server appeared, or encrypted traffic is being intercepted. There is no safe "
            "automatic fix (blocking the gateway would cut the network), so SEER opens an "
            "incident; the alert says how to find the device responsible."
        ),
        minimum_severity=4,
        match_rules=["mitm:*"],
        match_techniques=["T1557"],
        tactics=["Credential Access", "Collection"],
        mitre=[("T1557.002", "Adversary-in-the-Middle: ARP Cache Poisoning")],
        steps=[INCIDENT],
    ),
    Template(
        key="phishing",
        name="Phishing email delivered",
        description=(
            "A phishing email, or one failing DMARC, reached a mailbox. SEER opens an incident "
            "so it is followed up: remove the email and check whether anyone clicked."
        ),
        minimum_severity=3,
        match_rules=["email:phishing", "email:dmarc_fail_delivered"],
        match_techniques=["T1566"],
        tactics=["Initial Access"],
        mitre=[("T1566", "Phishing")],
        steps=[INCIDENT],
    ),
    Template(
        key="any-critical",
        name="Any other critical alert",
        description=(
            "The safety net: any critical alert no other playbook answers becomes an incident, "
            "so nothing serious is left as a loose alert."
        ),
        minimum_severity=5,
        catch_all=True,
        steps=[INCIDENT],
        verify_minutes=0,
    ),
]

BY_KEY = {template.key: template for template in TEMPLATES}


def build(template: Template, tenant_id: int, enabled: bool = True) -> Playbook:
    return Playbook(
        tenant_id=tenant_id,
        name=template.name,
        description=template.description,
        rule_name="*" if template.catch_all else "",
        match_rules=list(template.match_rules),
        match_techniques=list(template.match_techniques),
        frameworks=template.frameworks(),
        library_key=template.key,
        library_version=LIBRARY_VERSION,
        minimum_severity=template.minimum_severity,
        enabled=enabled,
        steps=[dict(item, parameters=dict(item["parameters"])) for item in template.steps],
        verify_minutes=template.verify_minutes,
    )


def _name_free(db: Session, tenant_id: int, name: str) -> str:
    """An organization may already have its own playbook with this name."""

    candidate, number = name, 2
    while (
        db.query(Playbook.id)
        .filter(Playbook.tenant_id == tenant_id, Playbook.name == candidate)
        .first()
        is not None
    ):
        candidate = f"{name} ({number})"
        number += 1
    return candidate


def install_for(db: Session, organization: Organization) -> int:
    """Add the templates this organization has not been given yet."""

    have = int(organization.playbook_library_version or 0)
    if have >= LIBRARY_VERSION:
        return 0

    existing = {
        key
        for (key,) in db.query(Playbook.library_key).filter(
            Playbook.tenant_id == organization.id, Playbook.library_key.isnot(None)
        )
    }

    added = 0
    for template in TEMPLATES:
        if template.since <= have or template.key in existing:
            continue
        playbook = build(template, organization.id)
        playbook.name = _name_free(db, organization.id, playbook.name)
        db.add(playbook)
        db.flush()
        added += 1

    organization.playbook_library_version = LIBRARY_VERSION

    if added:
        record_audit(
            db=db, tenant_id=organization.id, actor_user_id=None,
            action="PLAYBOOK_LIBRARY_INSTALLED", target_type="organization",
            target_id=str(organization.id),
            details={"version": LIBRARY_VERSION, "playbooks": added},
        )

    db.commit()
    return added


def install_everywhere(db: Session) -> int:
    """Give every organization the playbooks it is missing. Cheap when none is."""

    pending = (
        db.query(Organization)
        .filter(
            (Organization.playbook_library_version.is_(None))
            | (Organization.playbook_library_version < LIBRARY_VERSION)
        )
        .all()
    )

    return sum(install_for(db, organization) for organization in pending)


def restore_default(db: Session, playbook: Playbook) -> Playbook:
    """Put a library playbook back exactly as SEER ships it (keeps it on or off)."""

    template = BY_KEY.get(playbook.library_key or "")
    if template is None:
        raise ValueError("This playbook did not come from SEER's library.")

    fresh = build(template, playbook.tenant_id, enabled=playbook.enabled)
    for attribute in (
        "description", "rule_name", "match_rules", "match_techniques", "frameworks",
        "library_version", "minimum_severity", "steps", "verify_minutes",
    ):
        setattr(playbook, attribute, getattr(fresh, attribute))

    # The shipped name too, unless another playbook of theirs now uses it.
    if not is_shipped_name(playbook.name, template):
        playbook.name = _name_free(db, playbook.tenant_id, template.name)

    return playbook


def is_shipped_name(name: str, template: "Template") -> bool:
    """The template's name, or the numbered form given when it was taken."""

    return name == template.name or bool(
        re.fullmatch(re.escape(template.name) + r" \(\d+\)", name or "")
    )


def reinstall(db: Session, tenant_id: int, key: str) -> Playbook:
    """Add back a library playbook an organization deleted."""

    template = BY_KEY.get(key)
    if template is None:
        raise ValueError("There is no such playbook in SEER's library.")

    existing = (
        db.query(Playbook)
        .filter(Playbook.tenant_id == tenant_id, Playbook.library_key == key)
        .first()
    )
    if existing is not None:
        return existing

    playbook = build(template, tenant_id)
    playbook.name = _name_free(db, tenant_id, playbook.name)
    db.add(playbook)
    db.flush()
    return playbook
