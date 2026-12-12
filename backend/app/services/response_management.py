
import logging
from datetime import datetime, timezone
from typing import Any

from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.models.alert import Alert
from app.models.incident import Incident
from app.models.response_action import ResponseAction
from app.models.response_approval import ResponseApproval
from app.models.playbook import Playbook
from app.models.response_policy import ResponsePolicy
from app.models.user import User

from app.services.audit import record_audit
from app.services.soar.actors import SystemActor
from app.services.soar.action_registry import (
    ACTION_DEFINITIONS,
    action_registry,
)
from app.services.soar.targets import prepare_action_parameters

# Importing the handler modules registers every implemented action,
# wherever Response Management is used (API, scheduler, tests).
from app.services.soar import agent_actions  # noqa: F401
from app.services import notifications, playbooks
from app.services.soar import automated_actions  # noqa: F401
from app.services.soar import containment_actions  # noqa: F401
from app.services.soar import investigation  # noqa: F401

logger = logging.getLogger(__name__)


def create_response_request(
    db: Session,
    tenant_id: int,
    action_name: str,
    alert_id: int,
    source: str,
    parameters: dict[str, Any] | None = None,
    requested_by: int | None = None,
    incident_id: int | None = None,
    policy_id: int | None = None,
    playbook_id: int | None = None,
    auto_execute: bool = False,
) -> ResponseAction:
    """
    Create a human or automated response request.

    Action targets (for example the IP for block_ip) are resolved
    and validated here, so approvers review the real target.
    """

    source = source.upper()
    action_name = action_name.lower()

    if source not in ("HUMAN", "AUTOMATED"):
        raise HTTPException(400, "Invalid response source.")

    definition = ACTION_DEFINITIONS.get(action_name)

    if not definition:
        raise HTTPException(400, "Unknown response action.")

    if not action_registry.is_implemented(action_name):
        raise HTTPException(
            501,
            f"The {action_name} action is not implemented yet.",
        )

    if source == "HUMAN" and requested_by is None:
        raise HTTPException(
            400,
            "A human response requires a requester.",
        )

    requester = None

    if requested_by is not None:
        requester = (
            db.query(User)
            .filter(
                User.id == requested_by,
                User.organization_id == tenant_id,
                User.is_active.is_(True),
            )
            .first()
        )

        if not requester:
            raise HTTPException(404, "Requester not found.")

    # Verify that the alert belongs to this organization.
    alert = (
        db.query(Alert)
        .filter(
            Alert.id == alert_id,
            Alert.tenant_id == tenant_id,
        )
        .first()
    )

    if not alert:
        raise HTTPException(404, "Alert not found.")

    # An incident is optional, but must belong to the same organization.
    if incident_id is not None:
        incident = (
            db.query(Incident)
            .filter(
                Incident.id == incident_id,
                Incident.tenant_id == tenant_id,
            )
            .first()
        )

        if not incident:
            raise HTTPException(404, "Incident not found.")

    # An automated request needs something that authorized it: either an
    # enabled policy for this action, or an enabled playbook that lists it.
    policy = None
    playbook = None

    if source == "AUTOMATED" and playbook_id is not None:
        playbook = (
            db.query(Playbook)
            .filter(
                Playbook.id == playbook_id,
                Playbook.tenant_id == tenant_id,
                Playbook.enabled.is_(True),
            )
            .first()
        )

        if playbook is None:
            raise HTTPException(403, "No enabled playbook authorized this action.")

        if int(alert.severity) < playbook.minimum_severity:
            raise HTTPException(
                403,
                "Alert severity does not meet the playbook threshold.",
            )

    elif source == "AUTOMATED" and policy_id is not None:
        policy = (
            db.query(ResponsePolicy)
            .filter(
                ResponsePolicy.id == policy_id,
                ResponsePolicy.tenant_id == tenant_id,
                ResponsePolicy.action_name == action_name,
                ResponsePolicy.enabled.is_(True),
                ResponsePolicy.rule_name.in_(("*", alert.rule_name)),
            )
            .first()
        )

        if policy is None:
            raise HTTPException(
                403,
                "No matching automated response policy is enabled.",
            )

    elif source == "AUTOMATED":
        # Prefer an exact detection-rule match.
        policy = (
            db.query(ResponsePolicy)
            .filter(
                ResponsePolicy.tenant_id == tenant_id,
                ResponsePolicy.action_name == action_name,
                ResponsePolicy.enabled.is_(True),
                ResponsePolicy.rule_name == alert.rule_name,
            )
            .first()
        )

        # Fall back to the organization's wildcard policy.
        if policy is None:
            policy = (
                db.query(ResponsePolicy)
                .filter(
                    ResponsePolicy.tenant_id == tenant_id,
                    ResponsePolicy.action_name == action_name,
                    ResponsePolicy.enabled.is_(True),
                    ResponsePolicy.rule_name == "*",
                )
                .first()
            )

        if policy is None:
            raise HTTPException(
                403,
                "No matching automated response policy is enabled.",
            )

        try:
            severity = int(alert.severity)
        except (TypeError, ValueError):
            raise HTTPException(
                400,
                "The alert has an invalid severity value.",
            )

        if severity < policy.minimum_severity:
            raise HTTPException(
                403,
                "Alert severity does not meet the response policy threshold.",
            )

    # Policy parameters are defaults; request parameters win.
    merged_parameters = dict(
        (policy.parameters or {}) if policy is not None else {}
    )
    merged_parameters.update(parameters or {})

    # Raises 422 when the target is missing or unsafe to act on.
    resolved_parameters = prepare_action_parameters(
        db,
        alert,
        action_name,
        merged_parameters,
    )

    # Destructive actions require human approval...
    approval_required = definition.requires_approval

    # ...except reversible, limited ones (for example blocking an IP for an
    # hour through the SEER agent) that an organization has explicitly said
    # SEER may run by itself, either in the policy for this action or on the
    # playbook step. Everything else still waits for a person, and the
    # auto_executable flag means a step can never be set to run unattended
    # for an action that is not safe to reverse.
    if source == "AUTOMATED" and definition.auto_executable:
        if policy is not None and policy.auto_execute:
            approval_required = False

        if playbook is not None and auto_execute:
            approval_required = False

    if source == "AUTOMATED" and policy is not None:
        if not policy.auto_execute:
            approval_required = True

    initial_status = (
        "PENDING_APPROVAL"
        if approval_required
        else "APPROVED"
    )

    response = ResponseAction(
        tenant_id=tenant_id,
        alert_id=alert_id,
        incident_id=incident_id,
        action_name=action_name,
        source=source,
        status=initial_status,
        parameters=resolved_parameters,
        requested_by=requested_by,
    )

    db.add(response)
    db.flush()

    record_audit(
        db=db,
        tenant_id=tenant_id,
        actor_user_id=requested_by,
        action="RESPONSE_REQUESTED",
        target_type="response_action",
        target_id=str(response.id),
        details={
            "action_name": action_name,
            "source": source,
            "alert_id": alert_id,
            "incident_id": incident_id,
            "policy_id": policy.id if policy is not None else None,
            "status": initial_status,
            "target": {
                key: resolved_parameters[key]
                for key in ("ip", "agent_ids")
                if key in resolved_parameters
            },
        },
    )

    db.commit()
    db.refresh(response)

    # Tell whoever is listed that SEER is waiting on them. Until someone
    # answers, the containment does not happen, so a silent pending
    # request is the same as no response at all.
    if response.status == "PENDING_APPROVAL":
        notifications.send_approval_request(db, response)

    return response


def decide_response_request(
    db: Session,
    tenant_id: int,
    response_action_id: int,
    reviewer_id: int,
    decision: str,
    comments: str | None = None,
) -> ResponseAction:
    """Record an approval or rejection decision."""

    decision = decision.upper()

    if decision not in ("APPROVED", "REJECTED"):
        raise HTTPException(400, "Invalid approval decision.")

    reviewer = (
        db.query(User)
        .filter(
            User.id == reviewer_id,
            User.organization_id == tenant_id,
            User.is_active.is_(True),
        )
        .first()
    )

    if not reviewer:
        raise HTTPException(404, "Reviewer not found.")

    response = (
        db.query(ResponseAction)
        .filter(
            ResponseAction.id == response_action_id,
            ResponseAction.tenant_id == tenant_id,
        )
        .with_for_update()
        .first()
    )

    if not response:
        raise HTTPException(404, "Response request not found.")

    if response.status != "PENDING_APPROVAL":
        raise HTTPException(
            409,
            "This response is no longer awaiting approval.",
        )

    if response.requested_by == reviewer_id:
        raise HTTPException(
            403,
            "You cannot approve or reject your own response request.",
        )

    approval = ResponseApproval(
        tenant_id=tenant_id,
        response_action_id=response.id,
        reviewer_id=reviewer_id,
        decision=decision,
        comments=comments,
    )

    db.add(approval)

    response.status = decision

    if decision == "APPROVED":
        response.approved_by = reviewer_id
        response.approved_at = datetime.now(timezone.utc)

    record_audit(
        db=db,
        tenant_id=tenant_id,
        actor_user_id=reviewer_id,
        action=f"RESPONSE_{decision}",
        target_type="response_action",
        target_id=str(response.id),
        details={
            "action_name": response.action_name,
            "comments": comments,
        },
    )

    db.commit()
    db.refresh(response)

    # An approved playbook step is carried out at once, so the run moves on
    # without a second click. A rejected step ends its playbook, so the run
    # does not keep waiting for a decision that has already been made.
    if decision == "APPROVED" and (response.parameters or {}).get("playbook_run_id"):
        try:
            response = execute_response_request(db, tenant_id, response.id)
        except HTTPException:
            raise
        except Exception:
            db.rollback()
            logger.exception("Approved playbook step %s could not be executed", response.id)
    else:
        playbooks.on_response_finished(db, response)

    return response


def execute_response_request(
    db: Session,
    tenant_id: int,
    response_action_id: int,
) -> ResponseAction:
    """Execute an approved response through the existing SOAR registry."""

    response = (
        db.query(ResponseAction)
        .filter(
            ResponseAction.id == response_action_id,
            ResponseAction.tenant_id == tenant_id,
        )
        .with_for_update()
        .first()
    )

    if not response:
        raise HTTPException(404, "Response request not found.")

    if response.status != "APPROVED":
        raise HTTPException(
            409,
            "Only approved responses can be executed.",
        )

    alert = (
        db.query(Alert)
        .filter(
            Alert.id == response.alert_id,
            Alert.tenant_id == tenant_id,
        )
        .first()
    )

    if not alert:
        raise HTTPException(
            404,
            "Associated alert not found.",
        )

    requester = None

    if response.requested_by is not None:
        requester = (
            db.query(User)
            .filter(
                User.id == response.requested_by,
                User.organization_id == tenant_id,
            )
            .first()
        )

    # Automated responses execute as SEER, not as a fabricated user.
    actor = requester or SystemActor(
        id=None,
        organization_id=tenant_id,
    )

    response.status = "EXECUTING"
    response.started_at = datetime.now(timezone.utc)

    record_audit(
        db=db,
        tenant_id=tenant_id,
        actor_user_id=requester.id if requester else None,
        action="RESPONSE_EXECUTION_STARTED",
        target_type="response_action",
        target_id=str(response.id),
        details={
            "action_name": response.action_name,
            "source": response.source,
        },
    )

    # Commit execution state before invoking an action.
    db.commit()

    try:
        action_parameters = dict(response.parameters or {})

        if response.incident_id is not None:
            action_parameters.setdefault(
                "incident_id",
                response.incident_id,
            )

        if response.action_name.startswith("agent_"):
            action_parameters["response_action_id"] = response.id

        result = action_registry.execute(
            action_name=response.action_name,
            db=db,
            alert=alert,
            current_user=actor,
            parameters=action_parameters,
            approval_verified=True,
        )

        # Save the incident created by the automated action
        # against the response record as well.
        if (
            response.action_name == "create_incident"
            and isinstance(result, dict)
            and result.get("incident_id") is not None
        ):
            response.incident_id = result["incident_id"]

        if isinstance(result, dict) and result.get("pending"):
            # The agent does the work; the response stays EXECUTING until
            # it reports back (or the command expires).
            response.execution_result = result
            response.error_message = None

            record_audit(
                db=db,
                tenant_id=tenant_id,
                actor_user_id=requester.id if requester else None,
                action="RESPONSE_DISPATCHED",
                target_type="response_action",
                target_id=str(response.id),
                details={
                    "action_name": response.action_name,
                    "command_id": result.get("command_id"),
                    "dry_run": result.get("dry_run"),
                },
            )
            db.commit()
            db.refresh(response)
            return response

        response.status = "SUCCEEDED"
        response.execution_result = result or {}
        response.error_message = None

    except Exception as exc:
        db.rollback()

        response = (
            db.query(ResponseAction)
            .filter(
                ResponseAction.id == response_action_id,
                ResponseAction.tenant_id == tenant_id,
            )
            .with_for_update()
            .first()
        )

        response.status = "FAILED"
        response.error_message = str(exc)[:2000]
        response.execution_result = None

    response.completed_at = datetime.now(timezone.utc)

    record_audit(
        db=db,
        tenant_id=tenant_id,
        actor_user_id=requester.id if requester else None,
        action=f"RESPONSE_{response.status}",
        target_type="response_action",
        target_id=str(response.id),
        details={
            "action_name": response.action_name,
            "source": response.source,
            "error": response.error_message,
        },
    )

    db.commit()
    db.refresh(response)

    # Advance any playbook this response belongs to. A response left
    # EXECUTING (an agent command still in flight) advances later,
    # when the agent reports its result.
    playbooks.on_response_finished(db, response)

    return response
