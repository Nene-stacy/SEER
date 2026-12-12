"""
Windows Security and Sysmon events.

Accepts the common JSON shapes produced by Winlogbeat
({"winlog": {"event_id", "event_data", "computer_name", ...}}),
NXLog im_msvistalog ({"EventID", "Hostname", "Channel", ...} with
event data flattened), and flat exports ({"EventID", "Computer",
"EventData": {...}}).
"""

import re
from typing import Any

from app.services import malware_hashes
from app.services.ingestion.adapters import windows_threats
from app.services.ingestion.base import (
    NormalizedEvent,
    Signal,
    adapter_registry,
    clean,
    to_int,
)
from app.services.ingestion.timestamps import parse_timestamp


SECURITY_EVENT_TYPES = {
    4624: ("authentication_success", 1),
    4625: ("authentication_failure", 2),
    4648: ("explicit_credential_logon", 2),
    4672: ("special_privileges_assigned", 1),
    4720: ("account_created", 2),
    4722: ("account_enabled", 2),
    4724: ("password_reset_attempt", 2),
    4726: ("account_deleted", 3),
    4728: ("group_membership_added", 3),
    4732: ("group_membership_added", 3),
    4756: ("group_membership_added", 3),
    4740: ("account_locked_out", 3),
    4768: ("kerberos_tgt_request", 1),
    4771: ("authentication_failure", 2),  # Kerberos pre-auth failed
    4776: ("credential_validation", 1),
    1102: ("audit_log_cleared", 5),
    7045: ("service_installed", 3),
    # Process creation from the Security log. Unlike Sysmon it needs no
    # extra software, only "Audit Process Creation" (the SEER installer
    # turns it on, with command lines included).
    4688: ("process_creation", 1),
    4697: ("service_installed", 3),
    4698: ("scheduled_task_created", 3),
}

# The System log. 7045 lives here; 104 is "a log was cleared".
SYSTEM_EVENT_TYPES = {
    104: ("event_log_cleared", 4),
    7045: ("service_installed", 3),
}

# Microsoft-Windows-PowerShell/Operational. 4104 is the code PowerShell
# actually ran, after any -EncodedCommand has been decoded, so it sees what
# a command line hides.
POWERSHELL_EVENT_TYPES = {
    4104: ("powershell_script_block", 1),
}

# Microsoft-Windows-Windows Defender/Operational.
DEFENDER_EVENT_TYPES = {
    1116: ("malware_detected", 4),
    1117: ("malware_action_taken", 3),
    1119: ("malware_action_failed", 5),
    5001: ("defender_protection_disabled", 4),
    5007: ("defender_config_changed", 2),
    5010: ("defender_protection_disabled", 4),
    5012: ("defender_protection_disabled", 4),
}

# Event IDs repeat between logs (Defender's 1116 is not a Security event),
# so the log an event came from decides how it is read.
def _channel_kind(channel: str, provider: str) -> str:
    name = f"{channel} {provider}".lower()

    if "sysmon" in name:
        return "sysmon"
    if "defender" in name:
        return "defender"
    if "powershell" in name:
        return "powershell"
    if channel.lower() == "system":
        return "system"
    return "security"


# A scheduled task's XML names what it runs in <Command> and <Arguments>.
TASK_COMMAND = re.compile(r"<Command>(.*?)</Command>", re.I | re.S)
TASK_ARGUMENTS = re.compile(r"<Arguments>(.*?)</Arguments>", re.I | re.S)

SYSMON_EVENT_TYPES = {
    1: ("process_creation", 1),
    3: ("network_connection", 1),
    7: ("image_loaded", 1),
    8: ("remote_thread_created", 3),
    10: ("process_access", 2),
    11: ("file_created", 1),
    12: ("registry_change", 1),
    13: ("registry_change", 1),
    22: ("dns_query", 1),
    23: ("file_deleted", 1),
}

PRIVILEGED_GROUPS = {
    "administrators",
    "domain admins",
    "enterprise admins",
    "schema admins",
    "backup operators",
}

LSASS = re.compile(r"\\lsass\.exe$", re.I)
SYSMON_SHA256 = re.compile(r"SHA256=([0-9A-Fa-f]{64})")

# When a shipper sends Windows "string inserts" (an ordered list)
# instead of named EventData, these positions give the field names.
# Positions follow Microsoft's event schemas and Sysmon schema 4.x.
SECURITY_INSERTS = {
    4624: {5: "TargetUserName", 8: "LogonType", 10: "AuthenticationPackageName",
           17: "ProcessName", 18: "IpAddress", 19: "IpPort"},
    4625: {5: "TargetUserName", 7: "Status", 8: "FailureReason", 9: "SubStatus",
           10: "LogonType", 12: "AuthenticationPackageName", 18: "ProcessName",
           19: "IpAddress", 20: "IpPort"},
    4720: {0: "TargetUserName"},
    4726: {0: "TargetUserName"},
    4740: {0: "TargetUserName"},
    4728: {0: "MemberName", 2: "TargetUserName"},
    4732: {0: "MemberName", 2: "TargetUserName"},
    4756: {0: "MemberName", 2: "TargetUserName"},
    7045: {0: "ServiceName", 1: "ImagePath"},
}

SYSMON_INSERTS = {
    1: {3: "ProcessId", 4: "Image", 10: "CommandLine", 12: "User",
        17: "Hashes", 20: "ParentImage"},
    3: {3: "ProcessId", 4: "Image", 5: "User", 6: "Protocol", 9: "SourceIp",
        11: "SourcePort", 14: "DestinationIp", 16: "DestinationPort"},
    10: {3: "SourceProcessId", 5: "SourceImage", 8: "TargetImage"},
    11: {3: "ProcessId", 4: "Image", 5: "TargetFilename"},
    13: {3: "EventType", 4: "ProcessId", 5: "Image", 6: "TargetObject", 7: "Details"},
    22: {3: "ProcessId", 4: "QueryName"},
}


def _first(data: dict, *keys: str) -> Any:
    for key in keys:
        value = data.get(key)

        if value not in (None, "", "-"):
            return value

    return None


class WindowsEventAdapter:
    name = "windows"
    description = (
        "Windows Security log and Sysmon events as JSON "
        "(Winlogbeat, NXLog or flat EventID/EventData exports)."
    )
    input_format = "json"

    def parse(self, record) -> NormalizedEvent | None:
        if not isinstance(record, dict):
            return None

        winlog = record.get("winlog") if isinstance(record.get("winlog"), dict) else {}

        event_id = to_int(
            _first(winlog, "event_id")
            or _first(record, "EventID", "event_id", "EventId", "Id")
        )

        if event_id is None:
            return None

        # Event data may be nested (Winlogbeat, exports) or flat (NXLog).
        data = {}
        data.update(record)

        for nested in (
            record.get("EventData"),
            record.get("event_data"),
            winlog.get("event_data"),
        ):
            if isinstance(nested, dict):
                data.update(nested)

        channel_hint = str(
            _first(winlog, "channel")
            or _first(record, "Channel", "channel", "SourceName", "provider")
            or ""
        ).lower()
        inserts = record.get("StringInserts")

        if isinstance(inserts, list) and not any(
            isinstance(record.get(key), dict)
            for key in ("EventData", "event_data")
        ):
            positions = (
                SYSMON_INSERTS if "sysmon" in channel_hint else SECURITY_INSERTS
            ).get(event_id, {})

            for index, field_name in positions.items():
                if index < len(inserts):
                    data.setdefault(field_name, inserts[index])

        channel = str(
            _first(winlog, "channel")
            or _first(record, "Channel", "channel", "SourceName", "provider")
            or ""
        )
        provider = str(
            _first(winlog, "provider_name")
            or _first(record, "ProviderName", "SourceName", "Provider")
            or ""
        )
        kind = _channel_kind(channel, provider)
        is_sysmon = kind == "sysmon"

        host = record.get("host") if isinstance(record.get("host"), dict) else {}
        hostname = (
            _first(winlog, "computer_name")
            or _first(record, "Computer", "Hostname", "computer_name")
            or _first(host, "name", "hostname")
        )

        table = {
            "sysmon": SYSMON_EVENT_TYPES,
            "defender": DEFENDER_EVENT_TYPES,
            "powershell": POWERSHELL_EVENT_TYPES,
            "system": {**SECURITY_EVENT_TYPES, **SYSTEM_EVENT_TYPES},
        }.get(kind, SECURITY_EVENT_TYPES)
        event_type, severity = table.get(event_id, ("windows_event", 1))

        external_id = _first(winlog, "record_id") or _first(record, "RecordNumber", "EventRecordID")

        event = NormalizedEvent(
            event_type=event_type,
            severity=severity,
            timestamp=parse_timestamp(
                _first(record, "@timestamp", "TimeCreated", "EventTime", "timestamp")
            ),
            source="sysmon" if is_sysmon else "windows",
            windows_event_id=str(event_id),
            hostname=clean(hostname),
            message=clean(_first(record, "Message", "message")),
            metadata={"channel": channel or None, "provider": provider or None},
            external_id=(
                f"{hostname}:{channel}:{external_id}"
                if external_id is not None and hostname
                else None
            ),
        )

        if is_sysmon:
            return self._sysmon(event, event_id, data)
        if kind == "defender":
            return self._defender(event, event_id, data)
        if kind == "powershell":
            return self._powershell(event, event_id, data)
        if kind == "system" and event_id == 104:
            return self._log_cleared(event, data)

        return self._security(event, event_id, data)

    # -----------------------------------------------------

    @staticmethod
    def _apply(event: NormalizedEvent, signal: Signal | None) -> None:
        if signal is not None:
            event.severity = max(event.severity, signal.severity)
            event.signal = signal

    def _defender(self, event: NormalizedEvent, event_id: int, data: dict) -> NormalizedEvent:
        """Windows Defender: malware found, and Defender being switched off."""

        threat = clean(_first(data, "Threat Name", "ThreatName"))
        path = clean(_first(data, "Path", "Threat Path"))
        event.username = clean(_first(data, "Detection User", "User"))
        event.process_name = clean(_first(data, "Process Name", "ProcessName"))
        event.metadata.update({
            "threat_name": threat,
            "threat_path": path,
            "threat_severity": clean(_first(data, "Severity Name")),
            "action": clean(_first(data, "Action Name")),
        })
        where = f" on {event.hostname}" if event.hostname else ""

        if event_id == 1116:
            severe = str(_first(data, "Severity Name") or "").lower() in ("severe", "high")
            self._apply(event, Signal(
                rule="defender_malware_detected",
                title=f"Windows Defender detected {threat or 'malware'}{where}",
                severity=5 if severe else 4,
                mitre_techniques=["T1204"],
            ))
        elif event_id == 1117:
            self._apply(event, Signal(
                rule="defender_malware_remediated",
                title=f"Windows Defender removed {threat or 'malware'}{where}",
                severity=3,
            ))
        elif event_id == 1119:
            self._apply(event, Signal(
                rule="defender_remediation_failed",
                title=f"Windows Defender could NOT remove {threat or 'malware'}{where}",
                severity=5,
                mitre_techniques=["T1204"],
            ))
        elif event_id in (5001, 5010, 5012):
            self._apply(event, Signal(
                rule="defender_protection_disabled",
                title=f"Windows Defender protection switched off{where}",
                severity=4,
                mitre_techniques=["T1562.001"],
            ))
        elif event_id == 5007:
            new_value = str(_first(data, "New Value", "NewValue") or "")
            event.metadata["new_value"] = clean(new_value)

            # An exclusion lets malware sit in a folder Defender never scans.
            if "\\exclusions\\" in new_value.lower():
                self._apply(event, Signal(
                    rule="defender_exclusion_added",
                    title=f"Windows Defender exclusion added{where}",
                    severity=4,
                    mitre_techniques=["T1562.001"],
                ))

        return event

    def _powershell(self, event: NormalizedEvent, event_id: int, data: dict) -> NormalizedEvent:
        """PowerShell script blocks: judge the code that actually ran."""

        if event_id == 4104:
            script = clean(_first(data, "ScriptBlockText"))
            event.process_name = "powershell.exe"
            event.process_command_line = script
            event.metadata["script_path"] = clean(_first(data, "Path"))

            self._apply(event, windows_threats.inspect_process(
                "powershell.exe", script, None, event.hostname,
            ))

        return event

    def _log_cleared(self, event: NormalizedEvent, data: dict) -> NormalizedEvent:
        event.username = clean(_first(data, "SubjectUserName"))
        self._apply(event, Signal(
            rule="event_log_cleared",
            title=f"Windows {_first(data, 'Channel') or 'System'} log cleared on {event.hostname}",
            severity=4,
            mitre_techniques=["T1070.001"],
        ))
        return event

    # -----------------------------------------------------

    def _security(self, event: NormalizedEvent, event_id: int, data: dict) -> NormalizedEvent:
        event.username = clean(_first(data, "TargetUserName", "SubjectUserName"))
        event.source_ip = clean(_first(data, "IpAddress", "SourceAddress"))
        event.source_port = to_int(_first(data, "IpPort"))
        event.logon_type = clean(_first(data, "LogonType"))
        event.authentication_package = clean(
            _first(data, "AuthenticationPackageName", "PackageName")
        )
        event.failure_reason = clean(_first(data, "FailureReason"))
        event.process_name = clean(_first(data, "ProcessName"))

        status = clean(_first(data, "Status"))
        sub_status = clean(_first(data, "SubStatus"))

        if status or sub_status:
            event.event_status = f"{status or 'unknown'}; sub_status={sub_status}" if sub_status else status

        # Local logons report the loopback address or "-".
        if event.source_ip in ("::1", "127.0.0.1"):
            event.metadata["local_logon"] = True

        if event.event_type.startswith("authentication_"):
            event.action = "logon"
            event.outcome = event.event_type.rsplit("_", 1)[1]

        if event_id == 1102:
            event.signal = Signal(
                rule="security_log_cleared",
                title=f"Windows Security log cleared on {event.hostname}",
                severity=5,
                mitre_techniques=["T1070.001"],
            )

        if event.event_type == "group_membership_added":
            group = str(_first(data, "TargetUserName") or "")
            member = clean(_first(data, "MemberName", "MemberSid"))
            event.username = member or event.username
            event.metadata["group"] = group

            if group.lower() in PRIVILEGED_GROUPS:
                event.severity = 4
                event.signal = Signal(
                    rule="privileged_group_added",
                    title=f"{member} added to {group} on {event.hostname}",
                    severity=4,
                    mitre_techniques=["T1098"],
                )

        if event_id in (7045, 4697):
            service_file = clean(_first(data, "ImagePath", "ServiceFileName"))
            event.process_command_line = service_file
            event.metadata["service_name"] = clean(_first(data, "ServiceName"))

            # Attack tools install a service whose "program" is a script
            # or an encoded PowerShell command.
            self._apply(event, windows_threats.inspect_process(
                service_file, service_file, None, event.hostname,
            ))

        if event_id == 4688:
            # Security 4688: the new process, its command line (when the
            # "include command line" policy is on) and who started it.
            event.process_name = clean(_first(data, "NewProcessName"))
            event.process_command_line = clean(_first(data, "CommandLine"))
            event.process_id = clean(_first(data, "NewProcessId"))
            event.username = clean(_first(data, "TargetUserName", "SubjectUserName"))
            parent = clean(_first(data, "ParentProcessName"))
            event.metadata["parent_image"] = parent

            self._apply(event, windows_threats.inspect_process(
                event.process_name, event.process_command_line, parent, event.hostname,
            ))

        if event_id == 4698:
            content = str(_first(data, "TaskContent") or "")
            command = TASK_COMMAND.search(content)
            arguments = TASK_ARGUMENTS.search(content)
            task_line = " ".join(
                part.group(1).strip() for part in (command, arguments) if part
            )
            event.username = clean(_first(data, "SubjectUserName"))
            event.process_command_line = clean(task_line)
            event.metadata["task_name"] = clean(_first(data, "TaskName"))

            self._apply(event, windows_threats.inspect_process(
                task_line, task_line, None, event.hostname,
            ))

        return event

    def _sysmon(self, event: NormalizedEvent, event_id: int, data: dict) -> NormalizedEvent:
        event.process_name = clean(_first(data, "Image"))
        event.process_id = clean(_first(data, "ProcessId"))
        event.process_command_line = clean(_first(data, "CommandLine"))
        event.username = clean(_first(data, "User"))

        if event_id == 1:
            parent_image = clean(_first(data, "ParentImage"))
            event.metadata["parent_image"] = parent_image
            event.metadata["hashes"] = clean(_first(data, "Hashes"))

            signal = windows_threats.inspect_process(
                event.process_name, event.process_command_line,
                parent_image, event.hostname,
            )

            if signal is not None:
                event.severity = signal.severity
                event.signal = signal

            # Sysmon: "SHA256=ABC...,MD5=..." (whatever hashes it was set to take).
            sha = SYSMON_SHA256.search(str(_first(data, "Hashes") or ""))
            match = malware_hashes.lookup(sha.group(1)) if sha else None
            if match is not None:
                event.severity = 5
                event.signal = malware_hashes.signal_for(match, f"ran as {event.process_name}")

        elif event_id == 11:
            target = clean(_first(data, "TargetFilename", "TargetFileName"))
            event.metadata["target_filename"] = target

            signal = windows_threats.inspect_file(
                target, event.process_name, event.hostname
            )

            if signal is not None:
                event.severity = signal.severity
                event.signal = signal

        elif event_id in (12, 13):
            target_object = clean(_first(data, "TargetObject"))
            details = clean(_first(data, "Details"))
            event.metadata["registry_key"] = target_object

            signal = windows_threats.inspect_registry(
                target_object, details, event.hostname
            )

            if signal is not None:
                event.severity = signal.severity
                event.signal = signal

        elif event_id == 3:
            event.source_ip = clean(_first(data, "SourceIp"))
            event.destination_ip = clean(_first(data, "DestinationIp"))
            event.source_port = to_int(_first(data, "SourcePort"))
            event.destination_port = to_int(_first(data, "DestinationPort"))
            event.network_protocol = clean(_first(data, "Protocol"))

        elif event_id == 10:
            target = str(_first(data, "TargetImage") or "")
            event.metadata["target_image"] = target

            if LSASS.search(target):
                event.severity = 4
                event.signal = Signal(
                    rule="lsass_access",
                    title=f"Process accessed LSASS memory on {event.hostname}",
                    severity=4,
                    mitre_techniques=["T1003.001"],
                )

        elif event_id == 22:
            event.metadata["query_name"] = clean(_first(data, "QueryName"))

        return event


adapter_registry.register(WindowsEventAdapter())
