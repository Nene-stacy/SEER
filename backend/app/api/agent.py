"""
Endpoints used by the SEER agent installed on a server.

    POST /api/v1/agent/heartbeat   proves the agent is alive and reports its host
    POST /api/v1/agent/ingest      log lines read from the server's own log files
    POST /api/v1/agent/inventory   installed software, for vulnerability assessment

    GET  /api/v1/agent/install.sh          public, contains no secrets
    GET  /api/v1/agent/download/{target}   public, the agent program itself
    GET  /api/v1/agent/download/{target}.sha256

The agent authenticates with its own device key (X-SEER-API-Key). The key
only works for a device registered as a SEER agent, and an agent may only
send the log types listed in AGENT_SOURCE_TYPES. A stolen agent key cannot
be used to inject firewall, Windows or email events.
"""

import hashlib
import json
import os
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

from fastapi import APIRouter, BackgroundTasks, Depends, Header, HTTPException, Request, status
from fastapi.responses import FileResponse, PlainTextResponse
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from app.api.ingest import RATE_LIMIT_WINDOW_SECONDS, rate_limiter
from app.core.client_ip import get_client_ip
from app.core.tenant import get_db
from app.models.data_source import DataSource
from app.services.data_sources import (
    get_source_for_credential,
    record_delivery,
    record_heartbeat,
)
from app.services import agent_commands
from app.services.ingestion.adapters.agent_telemetry import TELEMETRY_TYPES
from app.services.ingestion.pipeline import (
    MAX_RECORDS_PER_REQUEST,
    ingest_records,
)
from app.services.ingestion.post_ingest import run_post_ingest
from app.services.integration_credentials import verify_integration_credential

router = APIRouter(prefix="/api/v1/agent", tags=["SEER Agent"])

# What an agent is allowed to send.
AGENT_SOURCE_TYPES = ("linux_syslog", "web_access", "agent_telemetry", "windows")

# Log lines arrive as {"log", "id"}; observations as {"id", "type", "time", "data"}.
# Windows events arrive as {"log": "<the event as a JSON object>", "id"}.

# SEER's limit for one record (pipeline.MAX_RECORD_BYTES).
MAX_WINDOWS_EVENT_BYTES = 64 * 1024

MAX_TELEMETRY_BYTES = 8192

MAX_BODY_BYTES = 2 * 1024 * 1024
MAX_INVENTORY_BODY_BYTES = 8 * 1024 * 1024
MAX_PACKAGES = 40_000
HEARTBEAT_INTERVAL_SECONDS = 30

TARGETS = ("linux-amd64", "linux-arm64", "windows-amd64", "windows-arm64")

AGENT_DIR = Path(
    os.getenv("SEER_AGENT_DIR", str(Path(__file__).resolve().parents[2] / "agent"))
)
DIST_DIR = Path(os.getenv("SEER_AGENT_DIST", str(AGENT_DIR / "dist")))


# ---------------------------------------------------------
# Authentication and request reading
# ---------------------------------------------------------


def _authenticate(db: Session, api_key: str | None):
    """Return (credential, device) for a valid agent key, else raise."""

    if not api_key:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "Missing device key",
            headers={"WWW-Authenticate": "ApiKey"},
        )

    credential = verify_integration_credential(db, api_key, "seer")

    if credential is None:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "Invalid or inactive device key",
            headers={"WWW-Authenticate": "ApiKey"},
        )

    device = get_source_for_credential(db, credential.id)

    if device is None or device.product != "seer_agent":
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "This key does not belong to a SEER agent.",
        )

    if not rate_limiter.allow(credential.id, db):
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "Rate limit exceeded for this device key.",
            headers={"Retry-After": str(RATE_LIMIT_WINDOW_SECONDS)},
        )

    return credential, device


async def _read_json(request: Request, limit: int) -> dict:
    declared = request.headers.get("content-length")

    if declared and declared.isdigit() and int(declared) > limit:
        raise HTTPException(413, f"Request body larger than {limit} bytes.")

    body = b""

    async for chunk in request.stream():
        body += chunk

        if len(body) > limit:
            raise HTTPException(413, f"Request body larger than {limit} bytes.")

    try:
        data = json.loads(body)
    except ValueError:
        raise HTTPException(400, "The request body is not valid JSON.")

    if not isinstance(data, dict):
        raise HTTPException(400, "Send a JSON object.")

    return data


# ---------------------------------------------------------
# Heartbeat
# ---------------------------------------------------------


class WatchedFile(BaseModel):
    kind: str = Field(max_length=30)
    path: str = Field(max_length=500)


class Listener(BaseModel):
    proto: str = Field(max_length=10)
    address: str = Field(max_length=64)
    port: int = Field(ge=0, le=65535)
    user: str | None = Field(default=None, max_length=64)
    process: str | None = Field(default=None, max_length=64)


class SessionInfo(BaseModel):
    user: str = Field(max_length=64)
    tty: str | None = Field(default=None, max_length=32)
    remote_ip: str | None = Field(default=None, max_length=45)
    host: str | None = Field(default=None, max_length=255)
    pid: int | None = Field(default=None, ge=0)
    since: int | None = None


class ResponseInfo(BaseModel):
    """What the agent's response helper reports about itself."""

    ready: bool = False
    active_blocks: int = Field(default=0, ge=0, le=100000)
    locked_accounts: int = Field(default=0, ge=0, le=100000)
    message: str | None = Field(default=None, max_length=200)


class Heartbeat(BaseModel):
    version: str = Field(max_length=40)
    hostname: str | None = Field(default=None, max_length=255)
    os: str | None = Field(default=None, max_length=200)
    kernel: str | None = Field(default=None, max_length=100)
    arch: str | None = Field(default=None, max_length=30)
    uptime_seconds: int | None = Field(default=None, ge=0)
    agent_uptime_seconds: int | None = Field(default=None, ge=0)
    watching: list[WatchedFile] = Field(default_factory=list, max_length=50)
    lines_sent: int = Field(default=0, ge=0)
    last_error: str | None = Field(default=None, max_length=300)
    unreadable: list[str] = Field(default_factory=list, max_length=50)
    # Network watching: what this server is listening on right now.
    listeners: list[Listener] = Field(default_factory=list, max_length=200)
    # "full" when programs owning sockets can be identified, else "partial".
    attribution: str | None = Field(default=None, max_length=20)
    telemetry_dropped: int = Field(default=0, ge=0)
    # Who is logged in now, and how much of each monitored area the
    # agent can really see ("full" or "partial: reason").
    response: ResponseInfo | None = None
    sessions: list[SessionInfo] = Field(default_factory=list, max_length=50)
    coverage: dict[str, str] = Field(default_factory=dict, max_length=20)

    @field_validator("coverage")
    @classmethod
    def _short_coverage(cls, value: dict[str, str]) -> dict[str, str]:
        return {str(key)[:40]: str(item)[:200] for key, item in value.items()}


@router.post("/heartbeat")
async def heartbeat(
    payload: Heartbeat,
    request: Request,
    x_seer_api_key: str | None = Header(default=None, alias="X-SEER-API-Key"),
    db: Session = Depends(get_db),
):
    def work():
        credential, device = _authenticate(db, x_seer_api_key)

        info = payload.model_dump()
        info["received_at"] = datetime.now(timezone.utc).isoformat()
        info["unreadable"] = [item[:500] for item in info["unreadable"]]

        source = record_heartbeat(
            db, credential.id, get_client_ip(request), info
        )

        return source

    source = await run_in_threadpool(work)

    return {
        "ok": True,
        "device": source.name,
        "interval_seconds": HEARTBEAT_INTERVAL_SECONDS,
    }


# ---------------------------------------------------------
# Response commands
# ---------------------------------------------------------


@router.get("/signing-key")
def signing_key():
    """
    SEER's public command-signing key. The installer stores it so the
    response helper can verify every command itself.
    """

    return {"algorithm": "ed25519", "public_key": agent_commands.public_key_b64()}


@router.post("/commands/poll")
async def poll_commands(
    x_seer_api_key: str | None = Header(default=None, alias="X-SEER-API-Key"),
    db: Session = Depends(get_db),
):
    """The agent asks for waiting commands for its own device only."""

    def work():
        _, device = _authenticate(db, x_seer_api_key)
        commands = agent_commands.pending_for_device(db, device)

        return [
            {
                "id": item.id,
                # The helper verifies the signature over exactly these bytes.
                "signed": agent_commands.canonical(item.payload).decode(),
                "signature": item.signature,
            }
            for item in commands
        ]

    return {"commands": await run_in_threadpool(work)}


class CommandResult(BaseModel):
    outcome: str = Field(pattern="^(ok|failed|refused|undone)$")
    message: str | None = Field(default=None, max_length=500)
    details: dict | None = None

    @field_validator("details")
    @classmethod
    def _small(cls, value):
        if value is not None and len(json.dumps(value, default=str)) > 2000:
            raise ValueError("details too large")
        return value


@router.post("/commands/{command_id}/result")
async def command_result(
    command_id: str,
    result: CommandResult,
    x_seer_api_key: str | None = Header(default=None, alias="X-SEER-API-Key"),
    db: Session = Depends(get_db),
):
    def work():
        _, device = _authenticate(db, x_seer_api_key)
        command = agent_commands.complete_command(
            db, device, command_id, result.outcome, result.message, result.details
        )
        return command.status

    return {"status": await run_in_threadpool(work)}


# ---------------------------------------------------------
# Logs
# ---------------------------------------------------------


def _clean_windows_event(record) -> dict | None:
    """The Windows agent sends each event as a JSON object in "log"."""

    if not (
        isinstance(record, dict)
        and isinstance(record.get("log"), str)
        and isinstance(record.get("id"), str)
        and len(record["log"]) <= MAX_WINDOWS_EVENT_BYTES
    ):
        return None

    try:
        event = json.loads(record["log"])
    except ValueError:
        return None

    return event if isinstance(event, dict) else None


def _clean_observation(record) -> dict | None:
    """Accept only well-formed observations of a known type, of bounded size."""

    if not isinstance(record, dict):
        return None

    kind = record.get("type")
    data = record.get("data")
    record_id = record.get("id")

    if kind not in TELEMETRY_TYPES or not isinstance(data, dict) or not isinstance(record_id, str):
        return None

    if len(json.dumps(data, default=str)) > MAX_TELEMETRY_BYTES:
        return None

    return {
        "id": record_id[:80],
        "type": kind,
        "time": str(record.get("time") or "")[:40] or None,
        "data": data,
    }


@router.post("/ingest")
async def agent_ingest(
    request: Request,
    background_tasks: BackgroundTasks,
    x_seer_api_key: str | None = Header(default=None, alias="X-SEER-API-Key"),
    db: Session = Depends(get_db),
):
    """
    Body: {"batches": [{"source_type": "linux_syslog",
                        "records": [{"log": "<line>", "id": "<unique id>"}]},
                       {"source_type": "agent_telemetry",
                        "records": [{"id": "...", "type": "network_connection",
                                     "time": "...", "data": {...}}]}]}

    "id" is unique per log line (file, inode and byte offset), so
    re-sending a batch after a network error never creates duplicates and
    two genuinely identical lines are never merged.
    """

    credential, device = await run_in_threadpool(
        _authenticate, db, x_seer_api_key
    )

    data = await _read_json(request, MAX_BODY_BYTES)
    batches = data.get("batches")

    if not isinstance(batches, list) or not batches:
        raise HTTPException(400, "Send {'batches': [{'source_type': ..., 'records': [...]}]}.")

    total = sum(
        len(batch.get("records", []))
        for batch in batches
        if isinstance(batch, dict) and isinstance(batch.get("records"), list)
    )

    if total > MAX_RECORDS_PER_REQUEST:
        raise HTTPException(
            413,
            f"At most {MAX_RECORDS_PER_REQUEST} records may be sent per request.",
        )

    defaults = {"hostname": device.hostname, "agent_name": device.name}
    client_ip = get_client_ip(request)

    def work():
        summary = {"stored": 0, "duplicates": 0, "ignored": 0, "rejected": 0}
        alert_ids: list[int] = []
        last_summary = None

        for batch in batches:
            if not isinstance(batch, dict):
                raise HTTPException(400, "Each batch must be an object.")

            source_type = batch.get("source_type")
            records = batch.get("records")

            if source_type not in AGENT_SOURCE_TYPES:
                raise HTTPException(
                    status.HTTP_403_FORBIDDEN,
                    f"A SEER agent may only send: {', '.join(AGENT_SOURCE_TYPES)}.",
                )

            if not isinstance(records, list):
                raise HTTPException(400, "'records' must be a list.")

            clean_records = []

            for record in records:
                if source_type == "agent_telemetry":
                    cleaned = _clean_observation(record)

                    if cleaned is None:
                        summary["rejected"] += 1
                    else:
                        clean_records.append(cleaned)

                elif source_type == "windows":
                    cleaned = _clean_windows_event(record)

                    if cleaned is None:
                        summary["rejected"] += 1
                    else:
                        clean_records.append(cleaned)

                elif (
                    isinstance(record, dict)
                    and isinstance(record.get("log"), str)
                    and isinstance(record.get("id"), str)
                ):
                    clean_records.append({"log": record["log"], "id": record["id"][:80]})
                else:
                    summary["rejected"] += 1

            result = ingest_records(
                db=db,
                tenant_id=credential.organization_id,
                source_type=source_type,
                records=clean_records,
                credential_id=credential.id,
                data_source_id=device.id,
                defaults=defaults,
            )

            summary["stored"] += result.stored
            summary["duplicates"] += result.duplicates
            summary["ignored"] += result.ignored
            summary["rejected"] += result.rejected
            alert_ids.extend(result.alerts_created)
            last_summary = result.last_summary or last_summary

        if summary["stored"]:
            record_delivery(
                db, credential.id, summary["stored"], last_summary, client_ip
            )

        return summary, alert_ids

    summary, alert_ids = await run_in_threadpool(work)

    if summary["stored"]:
        background_tasks.add_task(
            run_post_ingest, credential.organization_id, list(alert_ids)
        )

    return {"ok": True, **summary}


# ---------------------------------------------------------
# Software inventory
# ---------------------------------------------------------


class Package(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    version: str = Field(max_length=120)
    # Windows: who published it, which tells "Google Chrome" from a lookalike.
    publisher: str | None = Field(default=None, max_length=200)


class Hotfix(BaseModel):
    id: str = Field(max_length=40)
    installed_on: str | None = Field(default=None, max_length=20)


class Posture(BaseModel):
    """How a Windows machine is set up. Unknown facts stay None."""

    defender_realtime: bool | None = None
    defender_antivirus: bool | None = None
    defender_signature_age_days: int | None = Field(default=None, ge=0, le=100000)
    defender_tamper_protection: bool | None = None
    firewall_profiles_off: list[str] = Field(default_factory=list, max_length=5)
    smb1_enabled: bool | None = None
    rdp_enabled: bool | None = None
    rdp_nla: bool | None = None
    uac_enabled: bool | None = None
    guest_enabled: bool | None = None
    autologon_password: bool | None = None
    wdigest_plaintext: bool | None = None
    lsa_protection: bool | None = None
    llmnr_enabled: bool | None = None
    bitlocker_system_drive: bool | None = None
    local_admins: list[str] = Field(default_factory=list, max_length=200)


class Inventory(BaseModel):
    manager: str = Field(max_length=20)
    os_id: str | None = Field(default=None, max_length=50)
    os_version: str | None = Field(default=None, max_length=50)
    os_name: str | None = Field(default=None, max_length=200)
    # Windows: these were dropped before, so the update and build checks
    # never saw the data they need.
    os_build: str | None = Field(default=None, max_length=30)
    hotfixes: list[Hotfix] = Field(default_factory=list, max_length=5000)
    posture: Posture | None = None
    packages: list[Package] = Field(max_length=MAX_PACKAGES)


@router.post("/inventory")
async def agent_inventory(
    request: Request,
    x_seer_api_key: str | None = Header(default=None, alias="X-SEER-API-Key"),
    db: Session = Depends(get_db),
):
    credential, device = await run_in_threadpool(
        _authenticate, db, x_seer_api_key
    )

    data = await _read_json(request, MAX_INVENTORY_BODY_BYTES)

    try:
        inventory = Inventory.model_validate(data)
    except ValueError as error:
        # A malformed posture report must not cost the software list too.
        if not (isinstance(data, dict) and "posture" in data):
            raise HTTPException(422, f"Invalid inventory: {str(error)[:300]}")
        try:
            inventory = Inventory.model_validate({k: v for k, v in data.items() if k != "posture"})
        except ValueError as error:
            raise HTTPException(422, f"Invalid inventory: {str(error)[:300]}")

    def work():
        device.inventory = inventory.model_dump()
        device.inventory_at = datetime.now(timezone.utc)
        db.commit()

    await run_in_threadpool(work)

    return {"ok": True, "packages": len(inventory.packages)}


# ---------------------------------------------------------
# Public: installer and program download
# ---------------------------------------------------------


def _target_file(target: str) -> Path:
    if target not in TARGETS:
        raise HTTPException(404, "Unknown target.")

    path = DIST_DIR / f"seer-agent-{target}"

    if not path.is_file():
        raise HTTPException(
            404,
            "This SEER server was built without the agent program. "
            "Rebuild the backend image to include it.",
        )

    return path


@lru_cache(maxsize=8)
def _sha256(path: str, modified: float) -> str:
    digest = hashlib.sha256()

    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)

    return digest.hexdigest()


@router.get("/install.sh", response_class=PlainTextResponse)
def install_script():
    path = AGENT_DIR / "install.sh"

    if not path.is_file():
        raise HTTPException(404, "Installer not found on this server.")

    return PlainTextResponse(
        path.read_text(encoding="utf-8"),
        media_type="text/x-shellscript",
        headers={"Cache-Control": "no-store"},
    )


@router.get("/install.ps1", response_class=PlainTextResponse)
def install_script_windows():
    """The Windows installer for the SEER agent service. No secrets inside."""

    path = AGENT_DIR / "install.ps1"

    if not path.is_file():
        raise HTTPException(404, "Windows installer not found on this server.")

    return PlainTextResponse(
        path.read_text(encoding="utf-8"),
        media_type="text/plain",
        headers={"Cache-Control": "no-store"},
    )


@router.get("/windows-inventory.ps1", response_class=PlainTextResponse)
def windows_inventory_script():
    """
    The stand-alone Windows software inventory script.

    Superseded by the Windows agent (install.ps1), which sends inventory
    itself along with events and response. Kept for machines set up with
    Fluent Bit before the Windows agent existed.
    """

    path = AGENT_DIR / "windows-inventory.ps1"

    if not path.is_file():
        raise HTTPException(404, "Inventory script not found on this server.")

    return PlainTextResponse(
        path.read_text(encoding="utf-8"),
        media_type="text/plain",
        headers={"Cache-Control": "no-store"},
    )


@router.get("/download/{target}.sha256", response_class=PlainTextResponse)
def download_checksum(target: str):
    path = _target_file(target)
    digest = _sha256(str(path), path.stat().st_mtime)

    return PlainTextResponse(
        f"{digest}  seer-agent-{target}\n",
        headers={"Cache-Control": "no-store"},
    )


@router.get("/download/{target}")
def download_agent(target: str):
    path = _target_file(target)

    suffix = ".exe" if target.startswith("windows-") else ""

    return FileResponse(
        path,
        media_type="application/octet-stream",
        filename=f"seer-agent-{target}{suffix}",
        headers={"Cache-Control": "no-store"},
    )
