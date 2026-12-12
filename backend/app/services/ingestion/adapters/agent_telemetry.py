"""
Facts the SEER agent observes on a server: listening ports, outbound
connections and the network gateway's hardware address.

The agent reports plain facts. Deciding what is suspicious happens here,
on the server, so detection improves without reinstalling any agent.

Record shape:
{
  "id": "unique id for replay protection",
  "type": "listening_port_opened" | "network_connection" | "arp_gateway_changed"
          | "login_session" | "account_change" | "ssh_key_change"
          | "persistence_change" | "file_integrity_change",
  "time": "2026-11-29T10:00:00Z",
  "data": { ... facts, see below ... }
}
"""

import ipaddress
import re
from typing import Any

from app.services import malware_hashes
from app.services.ingestion.base import (
    NormalizedEvent,
    Signal,
    adapter_registry,
    clean,
    to_int,
)
from app.services.ingestion.timestamps import parse_timestamp

from app.services.ingestion.adapters import agent_activity

NETWORK_TYPES = (
    "listening_port_opened",
    "network_connection",
    "arp_gateway_changed",
)

TELEMETRY_TYPES = NETWORK_TYPES + agent_activity.ACTIVITY_TYPES

# Folders attackers use because any user may write there.
TEMP_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/", "/run/shm/")

SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "csh", "tcsh", "fish", "ash"}
NETWORK_TOOLS = {"nc", "ncat", "netcat", "socat", "telnet"}
INTERPRETERS = {"python", "python2", "python3", "perl", "ruby", "php", "node", "lua"}

# Ports that are normal for a server to listen on or call out to.
COMMON_OUTBOUND_PORTS = {53, 80, 123, 443, 465, 587, 993, 995, 8080, 8443}

# --- Windows ----------------------------------------------------------------
#
# The Windows agent reports the same facts (program, account, destination),
# so these rules are what Sysmon event 3 plus a detection ruleset would give.
# They are tuned for a company with no security team: an alert has to mean
# something, so ordinary software that happens to use the network never
# raises one.

# Folders where legitimate software essentially never runs from.
WINDOWS_ABUSED_DIRS = re.compile(r"\\(users\\public|\$recycle\.bin|perflogs)\\", re.I)
# Temp: attackers drop payloads here, but so do installers that unpack
# themselves and download the rest, so a Temp program calling out is only
# worth a look, not an emergency.
WINDOWS_TEMP_DIRS = re.compile(r"\\(appdata\\local\\temp|windows\\temp)\\", re.I)

WINDOWS_SHELLS = {"cmd.exe"}
WINDOWS_POWERSHELL = {"powershell.exe", "pwsh.exe", "powershell_ise.exe"}

# Trusted Windows programs attackers use to run their code ("living off the
# land"). They have no ordinary reason to talk to the internet themselves.
WINDOWS_LOLBINS = {
    "mshta.exe", "rundll32.exe", "regsvr32.exe", "wscript.exe", "cscript.exe",
    "certutil.exe", "msbuild.exe", "installutil.exe", "regasm.exe", "regsvcs.exe",
    "cmstp.exe", "odbcconf.exe", "msxsl.exe", "hh.exe", "forfiles.exe",
}

SUSPICIOUS_POWERSHELL = re.compile(
    r"\s-(e|en|enc|encodedcommand)\s|-w(indowstyle)?\s+hidden|\biex\b|invoke-expression|"
    r"downloadstring|downloadfile|net\.webclient|frombase64string",
    re.I,
)


def _is_public(address: str | None) -> bool:
    try:
        return bool(address) and ipaddress.ip_address(address).is_global
    except ValueError:
        return False


def _process_label(data: dict) -> str:
    name = clean(data.get("process"))
    pid = clean(data.get("pid"))

    if name and pid:
        return f"{name}[{pid}]"

    return name or (f"uid {data['uid']}" if data.get("uid") is not None else "unknown process")


def _from_temp(exe: str | None) -> bool:
    return bool(exe) and exe.startswith(TEMP_PREFIXES)


def _windows_abused(exe: str | None) -> bool:
    return bool(exe) and bool(WINDOWS_ABUSED_DIRS.search(exe))


def _process_name(data: dict) -> str:
    return (clean(data.get("process")) or "").lower()


class AgentTelemetryAdapter:
    name = "agent_telemetry"
    description = (
        "Network and host observations from the SEER agent (listening ports, "
        "outbound connections, gateway changes)."
    )
    input_format = "json"

    def parse(self, record: Any) -> NormalizedEvent | None:
        if not isinstance(record, dict):
            return None

        kind = record.get("type")
        data = record.get("data")

        if kind not in TELEMETRY_TYPES or not isinstance(data, dict):
            return None

        handler = {
            "listening_port_opened": self._listener,
            "network_connection": self._connection,
            "arp_gateway_changed": self._gateway,
            **agent_activity.HANDLERS,
        }[kind]

        event = handler(data)

        if kind in ("network_connection", "listening_port_opened") and data.get("sha256"):
            match = malware_hashes.lookup(data.get("sha256"))
            if match is not None:
                program = clean(data.get("exe")) or _process_label(data)
                doing = (
                    f"connected out to {data.get('remote_ip')}:{data.get('remote_port')}"
                    if kind == "network_connection"
                    else f"is listening on port {data.get('port')}"
                )
                event.severity = 5
                event.signal = malware_hashes.signal_for(match, f"{program} {doing}")

        event.timestamp = parse_timestamp(record.get("time"))
        event.external_id = clean(record.get("id"))
        event.source = "agent"

        # Facts kept for investigation.
        event.metadata.update({
            key: value for key, value in data.items()
            if isinstance(value, (str, int, float, bool)) or value is None
        })

        return event

    # -----------------------------------------------------

    def _listener(self, data: dict) -> NormalizedEvent:
        address = clean(data.get("address")) or "unknown"
        port = to_int(data.get("port"))
        process = _process_label(data)
        exe = clean(data.get("exe"))
        everywhere = address in ("0.0.0.0", "::", "*")

        event = NormalizedEvent(
            event_type="network_listener_opened",
            severity=3 if everywhere else 2,
            action="listen",
            outcome="success",
            destination_ip=address if address != "*" else None,
            destination_port=port,
            network_protocol=clean(data.get("proto")),
            username=clean(data.get("user")),
            process_name=clean(data.get("process")),
            process_id=clean(data.get("pid")),
            process_command_line=clean(data.get("cmdline")),
            message=(
                f"New listening port {data.get('proto', '?')}/{port} on {address} "
                f"opened by {process}"
                + (f" ({exe})" if exe else "")
            ),
        )

        name = _process_name(data)
        windows_bind = name in WINDOWS_SHELLS or name in WINDOWS_POWERSHELL or _windows_abused(exe)

        if _from_temp(exe) or name in SHELLS or name in NETWORK_TOOLS or windows_bind:
            event.severity = 4
            event.signal = Signal(
                rule="endpoint:suspicious_listener",
                title=(
                    f"Suspicious listening port {port} opened by {process}"
                    + (" from a temporary folder" if _from_temp(exe) else "")
                ),
                severity=4,
                mitre_techniques=["T1059", "T1571"],
            )

        return event

    def _connection(self, data: dict) -> NormalizedEvent:
        remote = clean(data.get("remote_ip"))
        port = to_int(data.get("remote_port"))
        state = clean(data.get("state")) or "established"
        process = _process_label(data)
        exe = clean(data.get("exe"))
        cmdline = clean(data.get("cmdline")) or ""
        public = _is_public(remote)

        event = NormalizedEvent(
            event_type="network_connection",
            severity=1,
            action="connect",
            outcome="attempt" if state == "attempt" else "success",
            source_ip=clean(data.get("local_ip")),
            source_port=to_int(data.get("local_port")),
            destination_ip=remote,
            destination_port=port,
            network_protocol=clean(data.get("proto")),
            username=clean(data.get("user")),
            process_name=clean(data.get("process")),
            process_id=clean(data.get("pid")),
            process_command_line=cmdline or None,
            message=(
                f"{process} {'tried to connect' if state == 'attempt' else 'connected'} to "
                f"{remote}:{port}" + (f" ({exe})" if exe else "")
            ),
        )

        if not public:
            return event

        name = _process_name(data)
        exposed = name in SHELLS or name in NETWORK_TOOLS or "/dev/tcp/" in cmdline

        # A shell or netcat talking to the internet is how reverse shells look.
        if exposed:
            event.severity = 5
            event.signal = Signal(
                rule="endpoint:reverse_shell",
                title=f"Possible reverse shell: {process} connected out to {remote}:{port}",
                severity=5,
                mitre_techniques=["T1059.004", "T1571"],
            )

        elif _from_temp(exe):
            event.severity = 4
            event.signal = Signal(
                rule="endpoint:temp_program_network",
                title=f"Program running from a temporary folder ({exe}) connected out to {remote}:{port}",
                severity=4,
                mitre_techniques=["T1105", "T1071"],
            )

        elif name in INTERPRETERS and port not in COMMON_OUTBOUND_PORTS:
            event.severity = 3

        else:
            self._windows_connection(event, data, name, exe, cmdline, process, remote, port)

        return event

    @staticmethod
    def _windows_connection(event, data, name, exe, cmdline, process, remote, port):
        """Windows programs that should not be talking to the internet."""

        def flag(rule, title, severity, techniques):
            event.severity = severity
            event.signal = Signal(rule=rule, title=title, severity=severity, mitre_techniques=techniques)

        where = f"{remote}:{port}"

        if name in WINDOWS_SHELLS:
            # cmd.exe does no networking of its own; owning a connection
            # means its input and output are wired to a remote machine.
            flag("endpoint:reverse_shell", f"Possible reverse shell: {process} connected out to {where}",
                 5, ["T1059.003", "T1571"])
        elif name in WINDOWS_LOLBINS:
            flag("endpoint:lolbin_network", f"{process} (a Windows tool attackers abuse) connected out to {where}",
                 4, ["T1218", "T1105"])
        elif name in WINDOWS_POWERSHELL:
            if SUSPICIOUS_POWERSHELL.search(cmdline):
                flag("endpoint:powershell_network", f"Hidden or encoded PowerShell connected out to {where}",
                     4, ["T1059.001", "T1105"])
            else:
                flag("endpoint:powershell_network", f"PowerShell connected out to {where}",
                     3, ["T1059.001"])
        elif _windows_abused(exe):
            flag("endpoint:temp_program_network", f"Program running from {exe} connected out to {where}",
                 4, ["T1105", "T1071"])
        elif exe and WINDOWS_TEMP_DIRS.search(exe):
            flag("endpoint:temp_program_network", f"Program running from a Temp folder ({exe}) connected out to {where}",
                 3, ["T1105", "T1071"])

    def _gateway(self, data: dict) -> NormalizedEvent:
        gateway = clean(data.get("gateway_ip")) or "unknown"
        old_mac = clean(data.get("old_mac")) or "unknown"
        new_mac = clean(data.get("new_mac")) or "unknown"

        # Same event type and rule as other MITM sources, so existing
        # policies and playbooks for ARP spoofing apply.
        event = NormalizedEvent(
            event_type="arp_spoofing",
            severity=5,
            action="arp_update",
            destination_ip=gateway,
            network_protocol="arp",
            message=(
                f"The network gateway {gateway} changed hardware address from "
                f"{old_mac} to {new_mac}. This is how ARP spoofing / man-in-the-middle "
                "attacks redirect traffic. It can also be a legitimate router replacement."
            ),
        )

        event.signal = Signal(
            rule="mitm:arp_spoofing",
            title=f"Possible man-in-the-middle: gateway {gateway} changed hardware address ({old_mac} to {new_mac})",
            severity=5,
            mitre_techniques=["T1557.002"],
        )

        return event


adapter_registry.register(AgentTelemetryAdapter())
