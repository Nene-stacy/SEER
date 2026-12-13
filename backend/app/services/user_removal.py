"""
Removing someone from an organization.

Deactivating only stops a person signing in; they stay in the list. Removing
takes them out of the organization for good. What it must not do is erase
the history of what they did: who approved a response, who closed an
incident, who said a scan target was the organization's own. In a security
tool that record is the point.

So, two cases:

  * Someone with no history at all, typically an invitation that was never
    accepted, is deleted outright.
  * Anyone else is removed but their row stays, emptied: they can never sign
    in again, their email and password are wiped, two-step sign-in is
    cleared, and they no longer appear in the list. Past actions still point
    at the row, shown as a removed user.

Either way their email is free to be invited again, and the removal is
written to the audit log with the address it had.
"""

from __future__ import annotations

import secrets
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.core.security import hash_password
from app.models.account_token import AccountToken
from app.models.audit_log import AuditLog
from app.models.data_source import DataSource
from app.models.incident import Incident
from app.models.incident_alert import IncidentAlert
from app.models.investigation_note import InvestigationNote
from app.models.response_action import ResponseAction
from app.models.response_approval import ResponseApproval
from app.models.user import User
from app.models.vulnerability import VulnerabilityFinding, VulnerabilityScan, VulnerabilityTarget

# Every column that records a person having done something.
HISTORY = (
    (AuditLog, AuditLog.actor_user_id),
    (Incident, Incident.assigned_to),
    (Incident, Incident.created_by),
    (IncidentAlert, IncidentAlert.added_by_user_id),
    (InvestigationNote, InvestigationNote.author_user_id),
    (ResponseAction, ResponseAction.requested_by),
    (ResponseAction, ResponseAction.approved_by),
    (ResponseApproval, ResponseApproval.reviewer_id),
    (DataSource, DataSource.created_by),
    (VulnerabilityTarget, VulnerabilityTarget.authorized_by),
    (VulnerabilityScan, VulnerabilityScan.started_by),
    (VulnerabilityFinding, VulnerabilityFinding.accepted_by),
)


def removed_email(user_id: int) -> str:
    """What a removed person's address becomes: unique, and never deliverable."""

    return f"removed-user-{user_id}@removed.invalid"


def has_history(db: Session, user_id: int) -> bool:
    return any(
        db.query(model.id).filter(column == user_id).first() is not None
        for model, column in HISTORY
    )


def remove(db: Session, user: User) -> str:
    """
    Remove this person. Returns "deleted" or "removed".

    The caller checks permission, organization and the last-admin rule, and
    commits.
    """

    db.query(AccountToken).filter(AccountToken.user_id == user.id).delete(
        synchronize_session=False
    )

    # Open work they were holding goes back to the team rather than waiting
    # on someone who is gone.
    db.query(Incident).filter(
        Incident.assigned_to == user.id,
        Incident.status.in_(("OPEN", "INVESTIGATING", "CONTAINED")),
    ).update({Incident.assigned_to: None}, synchronize_session=False)

    if not has_history(db, user.id):
        db.delete(user)
        return "deleted"

    user.email = removed_email(user.id)
    # Unguessable and never told to anyone, so the row cannot be signed into.
    user.password_hash = hash_password(secrets.token_urlsafe(32))
    user.is_active = False
    user.totp_enabled = False
    user.totp_secret = None
    user.totp_backup_codes = None
    user.totp_confirmed_at = None
    user.totp_last_step = None
    # Ends any session still open.
    user.token_version = (user.token_version or 0) + 1
    user.removed_at = datetime.now(timezone.utc)

    return "removed"
