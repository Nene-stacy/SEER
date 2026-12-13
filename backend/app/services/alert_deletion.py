"""
Deleting alerts.

Alerts build up: test runs, noisy rules, a brute-force burst that was dealt
with months ago. An administrator can delete them, one at a time, a
selection, or every resolved alert older than a number of days.

What deleting may not do is pull the record out from under work that is
still going on, so an alert is kept, and the reason given, when:

  * it belongs to an incident that is still open, being investigated or
    contained;
  * a response to it is waiting for approval, approved or running;
  * a playbook run for it is still running or waiting for approval.

Everything that only exists because of the alert goes with it: its notes,
its links to closed incidents, its finished responses and playbook runs and
their approvals, and the record of which notifications were sent about it.
The events it was raised from stay; they are the raw record of the network
and age out with the event retention. Each deletion is written to the audit
log with what was removed, so there is always a record that it happened.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from app.models.agent_command import AgentCommand
from app.models.alert import Alert
from app.models.incident import Incident
from app.models.incident_alert import IncidentAlert
from app.models.investigation_note import InvestigationNote
from app.models.notification import NotificationDelivery
from app.models.playbook import PlaybookRun
from app.models.response_action import ResponseAction
from app.models.response_approval import ResponseApproval
from app.services.audit import record_audit

MAX_PER_REQUEST = 500

ACTIVE_INCIDENT = ("OPEN", "INVESTIGATING", "CONTAINED")
ACTIVE_RESPONSE = ("PENDING_APPROVAL", "APPROVED", "EXECUTING")
ACTIVE_RUN = ("RUNNING", "WAITING_APPROVAL")

REASONS = {
    "incident": "It belongs to an incident that is still being handled. Close the incident first.",
    "response": "A response to it is waiting for approval or still running.",
    "playbook": "A playbook is still working on it.",
}


def _kept(db: Session, tenant_id: int, ids: list[int]) -> dict[int, str]:
    """The alerts among ids that must stay, with the reason for each."""

    kept: dict[int, str] = {}

    if not ids:
        return kept

    for (alert_id,) in (
        db.query(IncidentAlert.alert_id)
        .join(Incident, Incident.id == IncidentAlert.incident_id)
        .filter(
            IncidentAlert.alert_id.in_(ids),
            Incident.tenant_id == tenant_id,
            Incident.status.in_(ACTIVE_INCIDENT),
        )
    ):
        kept.setdefault(alert_id, REASONS["incident"])

    for (alert_id,) in db.query(ResponseAction.alert_id).filter(
        ResponseAction.alert_id.in_(ids),
        ResponseAction.status.in_(ACTIVE_RESPONSE),
    ):
        kept.setdefault(alert_id, REASONS["response"])

    for (alert_id,) in db.query(PlaybookRun.alert_id).filter(
        PlaybookRun.alert_id.in_(ids),
        PlaybookRun.status.in_(ACTIVE_RUN),
    ):
        kept.setdefault(alert_id, REASONS["playbook"])

    return kept


def _remove(db: Session, ids: list[int]) -> None:
    """Delete these alerts and what depends on them. ids must be deletable."""

    if not ids:
        return

    response_ids = [
        row[0]
        for row in db.query(ResponseAction.id).filter(ResponseAction.alert_id.in_(ids))
    ]

    if response_ids:
        # Commands sent to agents stay: they are what a machine was told to
        # do, and the agent's own journal refers to them.
        db.query(AgentCommand).filter(
            AgentCommand.response_action_id.in_(response_ids)
        ).update({AgentCommand.response_action_id: None}, synchronize_session=False)
        db.query(ResponseApproval).filter(
            ResponseApproval.response_action_id.in_(response_ids)
        ).delete(synchronize_session=False)
        db.query(NotificationDelivery).filter(
            NotificationDelivery.response_action_id.in_(response_ids)
        ).delete(synchronize_session=False)
        db.query(ResponseAction).filter(
            ResponseAction.id.in_(response_ids)
        ).delete(synchronize_session=False)

    db.query(NotificationDelivery).filter(
        NotificationDelivery.alert_id.in_(ids)
    ).delete(synchronize_session=False)
    db.query(PlaybookRun).filter(PlaybookRun.alert_id.in_(ids)).delete(synchronize_session=False)
    db.query(IncidentAlert).filter(IncidentAlert.alert_id.in_(ids)).delete(synchronize_session=False)
    db.query(InvestigationNote).filter(
        InvestigationNote.alert_id.in_(ids)
    ).delete(synchronize_session=False)

    # A later alert that recurred from one of these keeps standing on its own.
    db.query(Alert).filter(Alert.previous_alert_id.in_(ids)).update(
        {Alert.previous_alert_id: None}, synchronize_session=False
    )
    db.query(Alert).filter(Alert.id.in_(ids)).delete(synchronize_session=False)


def _audit(db: Session, tenant_id: int, actor_user_id: int, alerts: list[Alert], how: dict) -> None:
    record_audit(
        db,
        tenant_id=tenant_id,
        actor_user_id=actor_user_id,
        action="ALERTS_DELETED",
        target_type="alert",
        target_id=None,
        details={
            **how,
            "count": len(alerts),
            # Enough to know what was there; capped so one entry stays small.
            "alerts": [
                {
                    "id": alert.id,
                    "title": (alert.title or "")[:120],
                    "rule": alert.rule_name,
                    "severity": alert.severity,
                    "status": alert.status,
                }
                for alert in alerts[:50]
            ],
        },
    )


def delete_alerts(
    db: Session, tenant_id: int, actor_user_id: int, ids: list[int]
) -> tuple[list[int], dict[int, str]]:
    """
    Delete the given alerts of one organization.

    Returns the ids deleted and, for any kept, the reason. Ids that do not
    exist or belong to another organization are reported as not found,
    never touched.
    """

    wanted = list(dict.fromkeys(int(alert_id) for alert_id in ids))[:MAX_PER_REQUEST]

    alerts = (
        db.query(Alert)
        .filter(Alert.tenant_id == tenant_id, Alert.id.in_(wanted))
        .all()
    ) if wanted else []

    found = {alert.id for alert in alerts}
    kept = _kept(db, tenant_id, sorted(found))
    kept.update({alert_id: "No such alert." for alert_id in wanted if alert_id not in found})

    deletable = [alert for alert in alerts if alert.id not in kept]
    # Taken now: once deleted, the rows can no longer be read.
    deleted_ids = [alert.id for alert in deletable]

    if deletable:
        _audit(db, tenant_id, actor_user_id, deletable, {"how": "selected"})
        _remove(db, deleted_ids)

    db.commit()

    return deleted_ids, kept


def delete_resolved(
    db: Session,
    tenant_id: int,
    actor_user_id: int,
    older_than_days: int,
    now: datetime | None = None,
) -> tuple[int, int]:
    """
    Delete resolved alerts detected more than older_than_days ago.

    Returns (deleted, kept). Works through them in batches so a large
    clean-up does not hold one huge transaction.
    """

    cutoff = (now or datetime.now(timezone.utc)) - timedelta(days=max(0, older_than_days))
    deleted = 0
    kept_total: set[int] = set()

    while True:
        batch = (
            db.query(Alert)
            .filter(
                Alert.tenant_id == tenant_id,
                Alert.status == "RESOLVED",
                Alert.detected_at <= cutoff,
                ~Alert.id.in_(kept_total) if kept_total else True,
            )
            .order_by(Alert.id)
            .limit(MAX_PER_REQUEST)
            .all()
        )

        if not batch:
            break

        kept = _kept(db, tenant_id, [alert.id for alert in batch])
        kept_total.update(kept)
        deletable = [alert for alert in batch if alert.id not in kept]

        if deletable:
            _audit(
                db, tenant_id, actor_user_id, deletable,
                {"how": "resolved clean-up", "older_than_days": older_than_days},
            )
            _remove(db, [alert.id for alert in deletable])
            deleted += len(deletable)

        db.commit()

    return deleted, len(kept_total)
