"""
Signed commands from SEER to the response helper on an installed agent.

Safety design:
- Only a short list of typed actions exists; there is no way to send
  a shell command.
- Every command is signed with SEER's Ed25519 key. The helper that
  runs as root verifies the signature itself, so neither a stolen
  device key nor a compromised agent process can forge a command.
- A command names one device, expires in minutes and can run once.
- Each device has a response mode (off / practice / live) that an
  administrator sets, and hourly and active-block limits stop runaway
  automation.
"""

import base64
import hashlib
import json
import os
import uuid
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from fastapi import HTTPException
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models.agent_command import AgentCommand
from app.models.data_source import DataSource
from app.models.integration_credential import IntegrationCredential
from app.models.response_action import ResponseAction
from app.services.audit import record_audit

COMMAND_LIFETIME = timedelta(minutes=10)
MAX_COMMANDS_PER_HOUR = 30
MAX_ACTIVE_BLOCKS = 50
ONLINE_WITHIN = timedelta(minutes=3)

MIN_DURATION = 60
MAX_DURATION = 7 * 24 * 3600
DEFAULT_BLOCK_SECONDS = 3600
DEFAULT_LOCK_SECONDS = 24 * 3600
DEFAULT_ISOLATE_SECONDS = 4 * 3600

# Commands the agent's helper understands, and the arguments each takes.
ACTIONS = {
    "block_ip": {"ip", "duration_seconds"},
    "unblock_ip": {"ip"},
    "lock_account": {"user", "duration_seconds"},
    "unlock_account": {"user"},
    "end_session": {"user", "tty", "pid"},
    "kill_process": {"pid", "sha256", "path", "all_instances"},
    "quarantine_file": {"path", "sha256"},
    "restore_file": {"quarantine_id"},
    "remove_persistence": {"category", "path", "sha256"},
    "restore_persistence": {"backup_id"},
    "isolate_host": {"duration_seconds"},
    "release_host": set(),
}

# What reverses what. Ending a program has no opposite, so it is not here.
UNDO_OF = {
    "block_ip": "unblock_ip",
    "lock_account": "unlock_account",
    "quarantine_file": "restore_file",
    "remove_persistence": "restore_persistence",
    "isolate_host": "release_host",
}

# The response actions whose agent command can be undone from SEER.
UNDOABLE_RESPONSES = {
    "agent_block_ip", "agent_lock_account", "agent_quarantine_file",
    "agent_remove_persistence", "agent_isolate_host",
}


def undo_arguments(command: AgentCommand) -> dict:
    """The arguments of the command that reverses this one."""

    args = (command.payload or {}).get("args") or {}
    reverse = UNDO_OF[command.action]

    if reverse == "unblock_ip":
        return {"ip": args["ip"]}
    if reverse == "unlock_account":
        return {"user": args["user"]}
    # The helper keeps its backups under the id of the command that made
    # them, so that id is all it needs to put things back.
    if reverse == "restore_file":
        return {"quarantine_id": command.id}
    if reverse == "restore_persistence":
        return {"backup_id": command.id}
    return {}


def _signing_key() -> Ed25519PrivateKey:
    """Load the key SEER signs commands with.

    The private half never leaves the server. Agents only ever receive the
    public half (see public_key_b64) and use it to check commands.
    """
    configured = os.getenv("SEER_COMMAND_SIGNING_KEY", "").strip()

    if configured:
        try:
            seed = base64.b64decode(configured, validate=True)
        except Exception:
            raise RuntimeError("SEER_COMMAND_SIGNING_KEY must be base64.")

        if len(seed) != 32:
            raise RuntimeError("SEER_COMMAND_SIGNING_KEY must decode to 32 bytes.")
    else:
        # Works out of the box; set SEER_COMMAND_SIGNING_KEY to rotate it
        # independently of SECRET_KEY.
        from app.core import secret_store

        secret = secret_store.get("secret_key") or ""
        seed = hashlib.sha256(b"seer-command-signing-v1|" + secret.encode()).digest()

    return Ed25519PrivateKey.from_private_bytes(seed)


def public_key_b64() -> str:
    """The public key an agent's helper trusts, as base64 text."""
    raw = _signing_key().public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return base64.b64encode(raw).decode()


def canonical(payload: dict) -> bytes:
    """The exact bytes that are signed; the agent rebuilds the same."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()


def sign(payload: dict) -> str:
    """Sign a command so the helper can prove it came from SEER."""
    return base64.b64encode(_signing_key().sign(canonical(payload))).decode()


def _now() -> datetime:
    return datetime.now(timezone.utc)


# Databases can hand back datetimes without a timezone. Everything here is
# UTC, so mark them as UTC before comparing, or Python raises an error.
def _aware(value: datetime | None) -> datetime | None:
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def device_key_prefix(db: Session, source: DataSource) -> str:
    """The short, non-secret start of the device's key.

    Putting it inside each command ties the command to one device, so a
    command meant for server A is refused by server B.
    """
    credential = db.get(IntegrationCredential, source.credential_id)
    return credential.key_prefix


def response_ready(source: DataSource, allow_off: bool = False) -> tuple[bool, str]:
    """Can SEER act on this device right now? Says why not."""

    if source.response_mode == "off" and not allow_off:
        return False, (
            f"Response is switched off for {source.name}. An administrator "
            "can set it to practice or live on the device's page."
        )

    heartbeat = _aware(source.last_heartbeat_at)

    if heartbeat is None or _now() - heartbeat > ONLINE_WITHIN:
        return False, f"{source.name} is offline, so SEER cannot act on it."

    capability = (source.agent_info or {}).get("response") or {}

    if not capability.get("ready"):
        return False, (
            f"The response helper is not installed or not running on {source.name}. "
            "Reinstall the agent with SEER_RESPONSE=1."
        )

    return True, ""


def validate_args(action: str, args: dict) -> dict:
    allowed = ACTIONS.get(action)

    if allowed is None:
        raise HTTPException(422, f"Unknown agent action {action!r}.")

    unexpected = set(args) - allowed
    if unexpected:
        raise HTTPException(422, f"Unexpected arguments for {action}: {sorted(unexpected)}.")

    if "duration_seconds" in args:
        try:
            seconds = int(args["duration_seconds"])
        except (TypeError, ValueError):
            raise HTTPException(422, "duration_seconds must be a number.")

        args["duration_seconds"] = max(MIN_DURATION, min(seconds, MAX_DURATION))

    return args


def create_command(
    db: Session,
    source: DataSource,
    action: str,
    args: dict,
    response_action_id: int | None = None,
    undo_of: str | None = None,
) -> AgentCommand:
    """Sign and queue a command. Raises if the limits or readiness forbid it."""

    # Undoing something SEER did must stay possible after response is
    # switched off, or an administrator could be left unable to lift a block.
    ready, reason = response_ready(source, allow_off=undo_of is not None)

    if not ready:
        raise HTTPException(422, reason)

    args = validate_args(action, dict(args))
    now = _now()

    recent = (
        db.query(func.count(AgentCommand.id))
        .filter(
            AgentCommand.data_source_id == source.id,
            AgentCommand.created_at >= now - timedelta(hours=1),
        )
        .scalar()
    )

    if recent >= MAX_COMMANDS_PER_HOUR and undo_of is None:
        raise HTTPException(
            429,
            f"SEER already sent {recent} commands to {source.name} in the last hour. "
            "This limit stops runaway automation; an administrator can act manually.",
        )

    if action == "block_ip" and active_blocks(db, source.id) >= MAX_ACTIVE_BLOCKS:
        raise HTTPException(
            429,
            f"{source.name} already has {MAX_ACTIVE_BLOCKS} active blocks. "
            "Review or undo some before adding more.",
        )

    command_id = uuid.uuid4().hex
    expires = now + COMMAND_LIFETIME

    payload = {
        "v": 1,
        "id": command_id,
        "device": device_key_prefix(db, source),
        "tenant": source.organization_id,
        "action": action,
        "args": args,
        "dry_run": source.response_mode == "practice" and undo_of is None,
        "issued": int(now.timestamp()),
        "expires": int(expires.timestamp()),
    }

    command = AgentCommand(
        id=command_id,
        tenant_id=source.organization_id,
        data_source_id=source.id,
        response_action_id=response_action_id,
        action=action,
        payload=payload,
        signature=sign(payload),
        dry_run=payload["dry_run"],
        status="PENDING",
        undo_of=undo_of,
        expires_at=expires,
    )

    db.add(command)
    db.flush()

    record_audit(
        db=db,
        tenant_id=source.organization_id,
        actor_user_id=None,
        action="AGENT_COMMAND_QUEUED",
        target_type="agent_command",
        target_id=command_id,
        details={
            "device": source.name, "action": action, "args": args,
            "dry_run": command.dry_run, "response_action_id": response_action_id,
        },
    )

    return command


def active_blocks(db: Session, source_id: int) -> int:
    """How many live blocks a device has right now.

    A block counts while it was applied for real (not practice mode), has not
    been undone, and its time has not run out. Used for the 50-block cap.
    """
    now = _now()
    rows = (
        db.query(AgentCommand)
        .filter(
            AgentCommand.data_source_id == source_id,
            AgentCommand.action == "block_ip",
            AgentCommand.status == "SUCCEEDED",
            AgentCommand.dry_run.is_(False),
            AgentCommand.undone_at.is_(None),
        )
        .all()
    )

    count = 0
    for row in rows:
        seconds = int((row.payload.get("args") or {}).get("duration_seconds") or 0)
        done = _aware(row.completed_at) or now
        if done + timedelta(seconds=seconds) > now:
            count += 1

    return count


def pending_for_device(db: Session, source: DataSource) -> list[AgentCommand]:
    """Hand the device its waiting commands (each is delivered once per poll)."""

    now = _now()
    expire_old_commands(db, source.id)

    commands = (
        db.query(AgentCommand)
        .filter(
            AgentCommand.data_source_id == source.id,
            AgentCommand.tenant_id == source.organization_id,
            AgentCommand.status.in_(("PENDING", "DELIVERED")),
            AgentCommand.expires_at > now,
        )
        .order_by(AgentCommand.created_at.asc())
        .limit(10)
        .all()
    )

    # Oldest first, and only a few at a time, so one busy device cannot make a
    # single poll very large.
    for command in commands:
        # A command delivered but never answered is offered again; the
        # helper refuses to run an ID twice, so this cannot double-act.
        command.status = "DELIVERED"
        command.delivered_at = command.delivered_at or now
        command.attempts += 1

    db.commit()
    return commands


def expire_old_commands(db: Session, source_id: int | None = None) -> int:
    """Commands nobody ran in time are closed, and their response fails."""

    now = _now()
    query = db.query(AgentCommand).filter(
        AgentCommand.status.in_(("PENDING", "DELIVERED")),
        AgentCommand.expires_at <= now,
    )

    if source_id is not None:
        query = query.filter(AgentCommand.data_source_id == source_id)

    expired = query.all()

    for command in expired:
        command.status = "EXPIRED"
        command.completed_at = now
        command.error = "The agent did not run this command before it expired."
        _finish_response(db, command, "FAILED", error=command.error)

    if expired:
        db.commit()

    return len(expired)


def complete_command(
    db: Session,
    source: DataSource,
    command_id: str,
    outcome: str,
    message: str | None,
    details: dict | None,
) -> AgentCommand:
    """The helper reports what it did."""

    command = (
        db.query(AgentCommand)
        .filter(
            AgentCommand.id == command_id,
            AgentCommand.data_source_id == source.id,
            AgentCommand.tenant_id == source.organization_id,
        )
        .with_for_update()
        .first()
    )

    # The query above also filters on the device and tenant, so one device
    # can never report on another device's (or another customer's) command.
    if command is None:
        raise HTTPException(404, "Command not found.")

    now = _now()

    if outcome == "undone":
        # The helper removed a block or lock when its time ran out.
        if command.status != "SUCCEEDED":
            raise HTTPException(409, "Only a completed command can be undone.")
        command.undone_at = command.undone_at or now
        record_audit(
            db=db, tenant_id=command.tenant_id, actor_user_id=None,
            action="AGENT_COMMAND_UNDONE", target_type="agent_command",
            target_id=command.id,
            details={"device": source.name, "action": command.action, "reason": message},
        )
        db.commit()
        return command

    if command.status in ("SUCCEEDED", "FAILED", "REFUSED", "EXPIRED"):
        return command  # a repeated report changes nothing

    status = {"ok": "SUCCEEDED", "failed": "FAILED", "refused": "REFUSED"}.get(outcome)

    if status is None:
        raise HTTPException(422, "outcome must be ok, failed, refused or undone.")

    command.status = status
    command.completed_at = now
    command.result = {"message": (message or "")[:500], **(details or {})}
    command.error = None if status == "SUCCEEDED" else (message or status)[:500]

    # When this was an undo command that worked, mark the original block or
    # lock as lifted so it stops counting toward limits and shows as undone.
    if command.undo_of:
        original = db.get(AgentCommand, command.undo_of)
        if original is not None and status == "SUCCEEDED" and not command.dry_run:
            original.undone_at = now

    record_audit(
        db=db, tenant_id=command.tenant_id, actor_user_id=None,
        action=f"AGENT_COMMAND_{status}", target_type="agent_command",
        target_id=command.id,
        details={
            "device": source.name, "action": command.action,
            "dry_run": command.dry_run, "message": (message or "")[:300],
        },
    )

    response = _finish_response(
        db, command,
        "SUCCEEDED" if status == "SUCCEEDED" else "FAILED",
        result=command.result, error=command.error,
    )

    db.commit()

    # The response was left EXECUTING while the command travelled to the
    # device. Now that the device has answered, a playbook waiting on this
    # step can move on.
    if response is not None:
        from app.services import playbooks

        playbooks.on_response_finished(db, response)

    return command


def _finish_response(db, command, status, result=None, error=None):
    """Close the analyst-facing response once the device has answered.

    A response stays EXECUTING while the command travels to the device; this
    moves it to SUCCEEDED or FAILED and records the device's own words.
    Responses already finished are left alone.
    """
    if command.response_action_id is None:
        return None

    response = (
        db.query(ResponseAction)
        .filter(
            ResponseAction.id == command.response_action_id,
            ResponseAction.tenant_id == command.tenant_id,
        )
        .with_for_update()
        .first()
    )

    if response is None or response.status != "EXECUTING":
        return None

    response.status = status
    response.completed_at = _now()
    response.execution_result = {
        **(response.execution_result or {}),
        "command_status": command.status,
        "dry_run": command.dry_run,
        "agent_result": result or {},
    }
    response.error_message = error if status == "FAILED" else None

    record_audit(
        db=db, tenant_id=command.tenant_id, actor_user_id=None,
        action=f"RESPONSE_{status}", target_type="response_action",
        target_id=str(response.id),
        details={
            "action_name": response.action_name, "source": response.source,
            "error": response.error_message, "dry_run": command.dry_run,
        },
    )

    return response


def undo_response(db: Session, response: ResponseAction, actor_id: int | None) -> AgentCommand:
    """Queue the reverse of a completed block, lock, quarantine, removal or isolation."""

    if response.action_name not in UNDOABLE_RESPONSES:
        raise HTTPException(
            409,
            "Only blocks, account locks, quarantined files, removed autoruns "
            "and isolation can be undone. An ended program cannot be restarted from SEER.",
        )

    original = (
        db.query(AgentCommand)
        .filter(
            AgentCommand.response_action_id == response.id,
            AgentCommand.tenant_id == response.tenant_id,
        )
        .first()
    )

    if original is None or original.status != "SUCCEEDED" or original.dry_run:
        raise HTTPException(409, "There is no live completed action to undo.")

    if original.undone_at is not None:
        raise HTTPException(409, "This action was already undone.")

    source = db.get(DataSource, original.data_source_id)
    # The undo is a normal signed command like any other, so it passes the same
    # checks. It is only allowed to be the opposite of what was done.
    reverse = UNDO_OF[original.action]
    command = create_command(db, source, reverse, undo_arguments(original), undo_of=original.id)

    record_audit(
        db=db, tenant_id=response.tenant_id, actor_user_id=actor_id,
        action="RESPONSE_UNDO_REQUESTED", target_type="response_action",
        target_id=str(response.id),
        details={"command_id": command.id, "reverse_action": reverse},
    )

    db.commit()
    return command
