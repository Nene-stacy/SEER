"""Manage playbooks: ordered response actions with a check that they worked."""

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.permissions import ANALYST, ORG_ADMIN, VIEWER, require_roles
from app.core.tenant import get_db
from app.models.playbook import Playbook, PlaybookRun
from app.models.user import User
from app.services.audit import record_audit
from app.services import playbook_library
from app.services.playbooks import validate_steps
from app.services.soar.action_registry import ACTION_DEFINITIONS

router = APIRouter(prefix="/api/v1/playbooks", tags=["Playbooks"])

READERS = (ORG_ADMIN, ANALYST, VIEWER)


class StepIn(BaseModel):
    action: str
    parameters: dict = Field(default_factory=dict)
    # Whether the run carries on when this step does not succeed. Useful for
    # a step that is worth trying but not worth stopping for, such as
    # collecting evidence.
    continue_on_failure: bool = False
    # Whether this step runs without waiting for approval. Refused for
    # actions that cannot be undone.
    auto_execute: bool = False


def _check_patterns(value: list[str] | None) -> list[str] | None:
    if value is None:
        return None
    cleaned = [str(item).strip() for item in value if str(item).strip()]
    if len(cleaned) > 50 or any(len(item) > 120 for item in cleaned):
        raise ValueError("At most 50 patterns of up to 120 characters each.")
    return cleaned


class PlaybookIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    description: str = ""
    rule_name: str = "*"
    # Extra rules ("persistence:*") and MITRE ATT&CK techniques ("T1547")
    # the playbook answers. A playbook with either is not a catch-all.
    match_rules: list[str] = Field(default_factory=list)
    match_techniques: list[str] = Field(default_factory=list)
    minimum_severity: int = Field(default=4, ge=1, le=5)
    enabled: bool = False
    steps: list[StepIn]
    verify_minutes: int = Field(default=10, ge=0, le=1440)

    @field_validator("steps")
    @classmethod
    def check_steps(cls, value):
        if not value:
            raise ValueError("A playbook needs at least one step.")

        return value

    @field_validator("match_rules", "match_techniques")
    @classmethod
    def check_patterns(cls, value):
        return _check_patterns(value)


class PlaybookUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    description: str | None = None
    rule_name: str | None = None
    match_rules: list[str] | None = None
    match_techniques: list[str] | None = None

    @field_validator("match_rules", "match_techniques")
    @classmethod
    def check_patterns(cls, value):
        return _check_patterns(value)
    minimum_severity: int | None = Field(default=None, ge=1, le=5)
    enabled: bool | None = None
    steps: list[StepIn] | None = None
    verify_minutes: int | None = Field(default=None, ge=0, le=1440)


def _serialize(playbook: Playbook) -> dict:
    return {
        "id": playbook.id,
        "name": playbook.name,
        "description": playbook.description,
        "rule_name": playbook.rule_name,
        "match_rules": playbook.match_rules or [],
        "match_techniques": playbook.match_techniques or [],
        "frameworks": playbook.frameworks or {"tactics": [], "mitre": [], "owasp": []},
        "library_key": playbook.library_key,
        "built_in": playbook.library_key is not None,
        "minimum_severity": playbook.minimum_severity,
        "enabled": playbook.enabled,
        "steps": playbook.steps,
        "verify_minutes": playbook.verify_minutes,
        "created_at": playbook.created_at,
        "updated_at": playbook.updated_at,
    }


def _serialize_run(run: PlaybookRun) -> dict:
    return {
        "id": run.id,
        "playbook_id": run.playbook_id,
        "alert_id": run.alert_id,
        "status": run.status,
        "step_index": run.step_index,
        "step_results": run.step_results,
        "subject_kind": run.subject_kind,
        "subject_value": run.subject_value,
        "verify_after": run.verify_after,
        "outcome": run.outcome,
        "started_at": run.started_at,
        "finished_at": run.finished_at,
    }


def _rule_name(value: str, has_patterns) -> str:
    """A pattern playbook is never a catch-all, so it is not shown as "*"."""

    value = (value or "").strip()
    if has_patterns and value in ("", "*"):
        return ""
    return value or "*"


def _get(db: Session, tenant_id: int, playbook_id: int) -> Playbook:
    playbook = (
        db.query(Playbook)
        .filter(Playbook.id == playbook_id, Playbook.tenant_id == tenant_id)
        .first()
    )

    if playbook is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Playbook not found.")

    return playbook


def _checked_steps(steps: list[StepIn]) -> list[dict]:
    try:
        return validate_steps([step.model_dump() for step in steps])
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc))


@router.get("/actions")
def list_actions(user: User = Depends(require_roles(*READERS))) -> list[dict]:
    """The actions a step may use, so a client need not hardcode them."""

    return [
        {
            "name": name,
            "description": definition.description,
            "category": definition.category,
            "requires_approval": definition.requires_approval,
            "destructive": definition.destructive,
            "can_run_unattended": definition.auto_executable,
        }
        for name, definition in ACTION_DEFINITIONS.items()
    ]


@router.get("")
def list_playbooks(
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*READERS)),
) -> list[dict]:
    playbooks = (
        db.query(Playbook)
        .filter(Playbook.tenant_id == user.organization_id)
        .order_by(Playbook.name.asc())
        .all()
    )

    return [_serialize(item) for item in playbooks]


@router.post("", status_code=status.HTTP_201_CREATED)
def create_playbook(
    payload: PlaybookIn,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(ORG_ADMIN)),
) -> dict:
    playbook = Playbook(
        tenant_id=user.organization_id,
        name=payload.name.strip(),
        description=payload.description,
        rule_name=_rule_name(payload.rule_name, payload.match_rules or payload.match_techniques),
        match_rules=payload.match_rules or None,
        match_techniques=payload.match_techniques or None,
        minimum_severity=payload.minimum_severity,
        enabled=payload.enabled,
        steps=_checked_steps(payload.steps),
        verify_minutes=payload.verify_minutes,
    )

    db.add(playbook)

    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "A playbook with that name already exists.",
        )

    record_audit(
        db=db,
        tenant_id=user.organization_id,
        actor_user_id=user.id,
        action="PLAYBOOK_CREATED",
        target_type="playbook",
        target_id=str(playbook.id),
        details={"name": playbook.name, "enabled": playbook.enabled},
    )

    db.commit()
    db.refresh(playbook)

    return _serialize(playbook)


@router.get("/library")
def list_library(
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*READERS)),
) -> list[dict]:
    """
    SEER's built-in playbooks, and which of them this organization has.

    "changed" means an administrator edited the playbook; restoring it puts
    back SEER's version. "installed" is false when it was deleted, and it
    can be added back.
    """

    have = {
        item.library_key: item
        for item in db.query(Playbook).filter(
            Playbook.tenant_id == user.organization_id,
            Playbook.library_key.isnot(None),
        )
    }

    listing = []
    for template in playbook_library.TEMPLATES:
        installed = have.get(template.key)
        shipped = playbook_library.build(template, user.organization_id)
        listing.append({
            "key": template.key,
            "name": template.name,
            "description": template.description,
            "minimum_severity": template.minimum_severity,
            "match_rules": template.match_rules,
            "match_techniques": template.match_techniques,
            "frameworks": template.frameworks(),
            "steps": shipped.steps,
            "installed": installed is not None,
            "playbook_id": installed.id if installed else None,
            "enabled": installed.enabled if installed else False,
            "changed": bool(installed) and (
                any(
                    getattr(installed, field) != getattr(shipped, field)
                    for field in (
                        "description", "rule_name", "steps", "minimum_severity",
                        "match_rules", "match_techniques", "verify_minutes",
                    )
                )
                or not playbook_library.is_shipped_name(installed.name, template)
            ),
        })
    return listing


@router.post("/library/{key}", status_code=status.HTTP_201_CREATED)
def add_from_library(
    key: str,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(ORG_ADMIN)),
) -> dict:
    """Add back a built-in playbook that was deleted."""

    try:
        playbook = playbook_library.reinstall(db, user.organization_id, key)
    except ValueError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc))

    record_audit(
        db=db, tenant_id=user.organization_id, actor_user_id=user.id,
        action="PLAYBOOK_CREATED", target_type="playbook", target_id=str(playbook.id),
        details={"name": playbook.name, "library_key": key},
    )
    db.commit()
    db.refresh(playbook)
    return _serialize(playbook)


@router.post("/{playbook_id}/restore-default")
def restore_library_default(
    playbook_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(ORG_ADMIN)),
) -> dict:
    """Undo an administrator's changes to a built-in playbook."""

    playbook = _get(db, user.organization_id, playbook_id)

    try:
        playbook_library.restore_default(db, playbook)
    except ValueError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc))

    record_audit(
        db=db, tenant_id=user.organization_id, actor_user_id=user.id,
        action="PLAYBOOK_UPDATED", target_type="playbook", target_id=str(playbook.id),
        details={"restored_default": playbook.library_key},
    )
    db.commit()
    db.refresh(playbook)
    return _serialize(playbook)


@router.put("/{playbook_id}")
def update_playbook(
    playbook_id: int,
    payload: PlaybookUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(ORG_ADMIN)),
) -> dict:
    playbook = _get(db, user.organization_id, playbook_id)
    changes = payload.model_dump(exclude_unset=True)

    if "steps" in changes and changes["steps"] is not None:
        playbook.steps = _checked_steps(payload.steps)

    for field in (
        "name",
        "description",
        "rule_name",
        "minimum_severity",
        "enabled",
        "verify_minutes",
    ):
        if field in changes and changes[field] is not None:
            setattr(playbook, field, changes[field])

    for field in ("match_rules", "match_techniques"):
        if field in changes:
            setattr(playbook, field, changes[field] or None)

    # The same rule as when creating: an empty rule means "any rule" unless
    # the playbook names rule patterns or techniques instead.
    playbook.rule_name = _rule_name(
        playbook.rule_name, playbook.match_rules or playbook.match_techniques
    )

    record_audit(
        db=db,
        tenant_id=user.organization_id,
        actor_user_id=user.id,
        action="PLAYBOOK_UPDATED",
        target_type="playbook",
        target_id=str(playbook.id),
        details={"fields": sorted(changes)},
    )

    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "A playbook with that name already exists.",
        )

    db.refresh(playbook)

    return _serialize(playbook)


@router.delete("/{playbook_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_playbook(
    playbook_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(ORG_ADMIN)),
) -> None:
    playbook = _get(db, user.organization_id, playbook_id)

    # Runs reference the playbook, and they are the record of what SEER did.
    # Disabling keeps that history; deleting would have to destroy it.
    runs = (
        db.query(PlaybookRun)
        .filter(PlaybookRun.playbook_id == playbook.id)
        .count()
    )

    if runs:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            f"This playbook has {runs} run(s) on record. Disable it instead, "
            "so what it did stays auditable.",
        )

    record_audit(
        db=db,
        tenant_id=user.organization_id,
        actor_user_id=user.id,
        action="PLAYBOOK_DELETED",
        target_type="playbook",
        target_id=str(playbook.id),
        details={"name": playbook.name},
    )

    db.delete(playbook)
    db.commit()


@router.get("/runs")
def list_runs(
    status_filter: str | None = Query(default=None, alias="status"),
    alert_id: int | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*READERS)),
) -> list[dict]:
    query = db.query(PlaybookRun).filter(
        PlaybookRun.tenant_id == user.organization_id
    )

    if status_filter:
        query = query.filter(PlaybookRun.status == status_filter.upper())

    if alert_id is not None:
        query = query.filter(PlaybookRun.alert_id == alert_id)

    runs = query.order_by(PlaybookRun.id.desc()).limit(limit).all()

    return [_serialize_run(run) for run in runs]
