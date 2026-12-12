"""
Containment carried out by the SEER agent on the affected server.

These actions go through the same Response Management workflow as every
other action: requested, approved (or auto-approved by an organization's
policy), executed, audited. Executing one signs a command; the agent's
root helper does the work and reports back, and only then does the
response become SUCCEEDED or FAILED.
"""

import re
from typing import Any

from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.models.alert import Alert
from app.models.data_source import DataSource
from app.models.event import Event
from app.services.agent_commands import (
    DEFAULT_BLOCK_SECONDS,
    DEFAULT_ISOLATE_SECONDS,
    DEFAULT_LOCK_SECONDS,
    create_command,
    response_ready,
)
from app.services.soar import targets
from app.services.soar.action_registry import action_registry


def _unprocessable(detail: str) -> HTTPException:
    return HTTPException(422, detail)


# Every agent action starts the same way: find the server the alert came from,
# make sure it belongs to the same customer as the alert, and make sure it is
# ready to act. Doing this once here keeps the three actions consistent.
def _event_and_device(db: Session, alert: Alert, parameters: dict) -> tuple[Event | None, DataSource]:
    event = targets._alert_event(db, alert)
    device_id = parameters.get("data_source_id") or (event.data_source_id if event else None)

    if not device_id:
        raise _unprocessable(
            "This alert did not come from a server running the SEER agent, "
            "so SEER cannot act on it there."
        )

    source = (
        db.query(DataSource)
        .filter(
            DataSource.id == int(device_id),
            DataSource.organization_id == alert.tenant_id,
            DataSource.product == "seer_agent",
        )
        .first()
    )

    if source is None:
        raise _unprocessable("The agent device for this alert was not found.")

    ready, reason = response_ready(source)

    if not ready:
        raise _unprocessable(reason)

    return event, source


def _clean_user(value: Any) -> str:
    user = str(value or "").strip()

    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.$-]{0,31}", user):
        raise _unprocessable(f"{user!r} is not a valid account name.")

    return user


def _is_windows(source: DataSource) -> bool:
    """The agent reports its operating system in every heartbeat."""
    return str((source.agent_info or {}).get("os") or "").lower().startswith("windows")


# Accounts Windows creates itself. The Windows agent refuses them too.
WINDOWS_BUILTIN_ACCOUNTS = {
    "administrator", "guest", "defaultaccount", "wdagutilityaccount", "krbtgt", "system",
}


def _duration(parameters: dict, default: int) -> int:
    try:
        return int(parameters.get("duration_seconds") or default)
    except (TypeError, ValueError):
        raise _unprocessable("duration_seconds must be a number.")


# The prepare_* functions run when a response is *requested*, before anyone
# approves it. They fill in defaults (target, duration, device) and reject bad
# targets early, so an analyst sees the problem now instead of after approval.
# Events where the machine itself reached out: the other side of the
# connection (the destination) is the attacker, not the source.
OUTBOUND_EVENT_TYPES = {"network_connection"}


def attacker_ip(event: Event | None) -> str | None:
    """The outside address an alert is about."""

    if event is None:
        return None

    if event.event_type in OUTBOUND_EVENT_TYPES and event.destination_ip:
        return event.destination_ip

    return event.source_ip


def prepare_block(db: Session, alert: Alert, parameters: dict) -> dict:
    event, source = _event_and_device(db, alert, parameters)
    ip_value = parameters.get("ip") or attacker_ip(event)

    if not ip_value:
        raise _unprocessable("agent_block_ip needs an IP, and the alert's event names no attacker address.")

    # Never block the address SEER sees the agent connecting from, or we
    # could cut the server off from SEER and lose the ability to undo it.
    protected = [value for value in (source.last_seen_ip, source.last_test_ip) if value]

    prepared = dict(parameters)
    prepared["ip"] = targets.validate_block_target(ip_value, protected)
    prepared["duration_seconds"] = _duration(parameters, DEFAULT_BLOCK_SECONDS)
    prepared["data_source_id"] = source.id
    prepared["device"] = source.name
    return prepared


def prepare_lock(db: Session, alert: Alert, parameters: dict) -> dict:
    event, source = _event_and_device(db, alert, parameters)
    user = _clean_user(parameters.get("user") or (event.username if event else None))

    # Locking root could lock the owner out completely, so it is refused here
    # and again on the server by the helper (two independent checks).
    if user == "root":
        raise _unprocessable("SEER will not lock the root account.")

    if _is_windows(source) and user.lower() in WINDOWS_BUILTIN_ACCOUNTS:
        raise _unprocessable(f"SEER will not lock the built-in Windows account {user}.")

    prepared = dict(parameters)
    prepared["user"] = user
    prepared["duration_seconds"] = _duration(parameters, DEFAULT_LOCK_SECONDS)
    prepared["data_source_id"] = source.id
    prepared["device"] = source.name
    return prepared


def prepare_end_session(db: Session, alert: Alert, parameters: dict) -> dict:
    event, source = _event_and_device(db, alert, parameters)
    user = _clean_user(parameters.get("user") or (event.username if event else None))

    if _is_windows(source):
        # Windows has no terminals. The agent reads the user's live sessions
        # itself at the moment it acts (query user) and signs out only those,
        # so SEER sends the user and, optionally, one session ID.
        session = str(parameters.get("tty") or parameters.get("session_id") or "").strip()

        if session and not re.fullmatch(r"\d{1,5}", session):
            raise _unprocessable("A Windows session ID is a number.")

        prepared = dict(parameters)
        prepared.pop("session_id", None)
        prepared.update({
            "user": user, "tty": session, "pid": 0,
            "data_source_id": source.id, "device": source.name,
        })
        return prepared

    tty, pid = parameters.get("tty"), parameters.get("pid")

    if not tty or not pid:
        # Find the live session from what the agent last reported.
        wanted_ip = event.source_ip if event is not None else None
        of_user = [
            item for item in ((source.agent_info or {}).get("sessions") or [])
            if item.get("user") == user
        ]
        sessions = [item for item in of_user if wanted_ip and item.get("remote_ip") == wanted_ip] or of_user

        if len(sessions) != 1:
            raise _unprocessable(
                f"SEER found {len(sessions)} sessions for {user}; name the one to end "
                "(tty and pid), or there is nothing to end."
            )

        tty, pid = sessions[0].get("tty"), sessions[0].get("pid")

    try:
        pid = int(pid)
    except (TypeError, ValueError):
        raise _unprocessable("pid must be a number.")

    prepared = dict(parameters)
    prepared.update({
        "user": user, "tty": str(tty), "pid": pid,
        "data_source_id": source.id, "device": source.name,
    })
    return prepared


# ---- endpoint actions ---------------------------------------------------------
#
# Ending a program, quarantining a file, removing persistence and isolating
# the machine. What to act on comes from the alert's own event: the agent
# record it was raised from carries the process ID, the program's path and
# its SHA-256 fingerprint. The agent checks all of it again on the machine
# before acting, so a stale or wrong detail leads to a refusal, not to the
# wrong program being touched.

SHA256 = re.compile(r"^[0-9a-f]{64}$")
SYSMON_SHA256 = re.compile(r"SHA256=([0-9A-Fa-f]{64})")

# Persistence the agent can take out on Windows, as its sensor names it.
WINDOWS_REMOVABLE = {
    "registry_autorun", "windows_service", "scheduled_task", "startup_folder", "dropped_executable",
}

# Linux startup files that are wholly the attacker's, so moving the whole
# file is the right fix. Shared files (/etc/crontab, rc.local, shell
# profiles) hold other people's lines too and are left for a person.
LINUX_REMOVABLE_PREFIXES = (
    "/etc/cron.d/", "/var/spool/cron/", "/etc/systemd/system/", "/lib/systemd/system/",
    "/usr/lib/systemd/system/", "/etc/init.d/",
)
LINUX_REMOVABLE_FILES = {"/etc/ld.so.preload"}


def evidence(event: Event | None) -> dict:
    """The details an agent record carries, wherever the adapter put them."""

    if event is None:
        return {}

    raw = event.raw_data if isinstance(event.raw_data, dict) else {}
    data = raw.get("data") if isinstance(raw.get("data"), dict) else {}
    # Windows Event Log records (Sysmon) keep their fields flat or under
    # EventData / event_data / winlog.event_data, depending on the shipper.
    fields: dict = dict(raw)
    winlog = raw.get("winlog") if isinstance(raw.get("winlog"), dict) else {}
    for nested in (raw.get("EventData"), raw.get("event_data"), winlog.get("event_data")):
        if isinstance(nested, dict):
            fields.update(nested)

    found = {
        "pid": data.get("pid") or fields.get("ProcessId") or event.process_id,
        "exe": data.get("exe") or fields.get("Image"),
        "sha256": data.get("sha256"),
        "path": data.get("path") or fields.get("TargetFilename"),
        "target": data.get("target"),
        "category": data.get("category"),
        "change": data.get("change"),
        "platform": data.get("platform"),
    }

    if not found["sha256"] and isinstance(fields.get("Hashes"), str):
        match = SYSMON_SHA256.search(fields["Hashes"])
        if match:
            found["sha256"] = match.group(1)

    if isinstance(found["sha256"], str):
        found["sha256"] = found["sha256"].strip().lower()
        if not SHA256.fullmatch(found["sha256"]):
            found["sha256"] = None

    return found


def _device_fields(source: DataSource) -> dict:
    return {"data_source_id": source.id, "device": source.name}


def prepare_kill(db: Session, alert: Alert, parameters: dict) -> dict:
    event, source = _event_and_device(db, alert, parameters)
    found = evidence(event)

    try:
        pid = int(parameters.get("pid") or found["pid"] or 0)
    except (TypeError, ValueError):
        pid = 0

    if pid <= 4:
        raise _unprocessable("The alert does not name a running process to end.")

    sha256 = str(parameters.get("sha256") or found["sha256"] or "").lower() or None
    path = parameters.get("path") or found["exe"]

    if not sha256 and not path:
        raise _unprocessable(
            "The alert names a process but not its program, so SEER cannot prove "
            "which program it would end."
        )

    prepared = dict(parameters)
    prepared.update({"pid": pid, **_device_fields(source)})
    if sha256:
        prepared["sha256"] = sha256
        # With a fingerprint, every copy of the same program is ended too.
        prepared.setdefault("all_instances", True)
    else:
        prepared.pop("sha256", None)
        prepared["all_instances"] = False
    if path:
        prepared["path"] = str(path)
    return prepared


def prepare_quarantine(db: Session, alert: Alert, parameters: dict) -> dict:
    event, source = _event_and_device(db, alert, parameters)
    found = evidence(event)

    # For an autorun the file to move is the program it starts (target);
    # for a connection, the program that connected; for a dropped file or
    # Startup item, the file itself.
    path = parameters.get("path") or found["target"] or found["exe"] or found["path"]
    sha256 = str(parameters.get("sha256") or found["sha256"] or "").lower()

    if not path:
        raise _unprocessable("The alert does not name a file to quarantine.")

    if not SHA256.fullmatch(sha256):
        raise _unprocessable(
            "The alert has no fingerprint for this file, so SEER cannot prove the "
            "file it would move is the one from the alert."
        )

    prepared = dict(parameters)
    prepared.update({"path": str(path), "sha256": sha256, **_device_fields(source)})
    return prepared


def prepare_remove_persistence(db: Session, alert: Alert, parameters: dict) -> dict:
    event, source = _event_and_device(db, alert, parameters)
    found = evidence(event)

    category = parameters.get("category") or found["category"]
    path = parameters.get("path") or found["path"]

    if not category or not path:
        raise _unprocessable("The alert does not describe an autorun, task, service or file to remove.")

    if found["change"] == "removed":
        raise _unprocessable("The alert is about something that was removed; there is nothing to take out.")

    if _is_windows(source):
        if category not in WINDOWS_REMOVABLE:
            raise _unprocessable(f"SEER cannot remove {category} items; the alert says how to fix it by hand.")
    else:
        path = str(path)
        if not (path in LINUX_REMOVABLE_FILES or path.startswith(LINUX_REMOVABLE_PREFIXES) or category == "web"):
            raise _unprocessable(
                f"{path} is shared with other settings, so SEER will not move it; "
                "remove the attacker's line by hand."
            )
        category = "file"

    prepared = dict(parameters)
    prepared.update({"category": category, "path": str(path), **_device_fields(source)})
    sha256 = parameters.get("sha256") or (found["sha256"] if category in ("startup_folder", "dropped_executable") else None)
    if sha256:
        prepared["sha256"] = str(sha256).lower()
    else:
        prepared.pop("sha256", None)
    return prepared


def prepare_isolate(db: Session, alert: Alert, parameters: dict) -> dict:
    _, source = _event_and_device(db, alert, parameters)

    prepared = dict(parameters)
    prepared["duration_seconds"] = _duration(parameters, DEFAULT_ISOLATE_SECONDS)
    prepared.update(_device_fields(source))
    return prepared


def _handler(command_action: str, argument_names: tuple[str, ...]):
    def run(db: Session, alert: Alert, actor, parameters: dict) -> dict:
        source = db.get(DataSource, int(parameters["data_source_id"]))

        if source is None or source.organization_id != alert.tenant_id:
            raise HTTPException(404, "Device not found.")

        response_id = parameters.get("response_action_id")
        args = {name: parameters[name] for name in argument_names if name in parameters}

        command = create_command(db, source, command_action, args, response_action_id=response_id)
        db.commit()

        return {
            "pending": True,
            "command_id": command.id,
            "device": source.name,
            "dry_run": command.dry_run,
            "message": (
                f"Command {command_action} sent to {source.name}"
                + (" in practice mode (nothing will change)." if command.dry_run else ".")
            ),
        }

    return run


action_registry.register("agent_block_ip", _handler("block_ip", ("ip", "duration_seconds")))
action_registry.register("agent_lock_account", _handler("lock_account", ("user", "duration_seconds")))
action_registry.register("agent_end_session", _handler("end_session", ("user", "tty", "pid")))
action_registry.register("agent_kill_process", _handler("kill_process", ("pid", "sha256", "path", "all_instances")))
action_registry.register("agent_quarantine_file", _handler("quarantine_file", ("path", "sha256")))
action_registry.register("agent_remove_persistence", _handler("remove_persistence", ("category", "path", "sha256")))
action_registry.register("agent_isolate_host", _handler("isolate_host", ("duration_seconds",)))

targets.PARAMETER_PREPARERS.update({
    "agent_block_ip": prepare_block,
    "agent_lock_account": prepare_lock,
    "agent_end_session": prepare_end_session,
    "agent_kill_process": prepare_kill,
    "agent_quarantine_file": prepare_quarantine,
    "agent_remove_persistence": prepare_remove_persistence,
    "agent_isolate_host": prepare_isolate,
})
