"""
SEER automated response engine.

Evaluates company response policies against new alerts,
uses AI for supporting analysis, and submits qualifying
actions through the existing Response Management workflow.

Company policies control automation. AI does not authorize actions.
"""

import logging
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.core.database import SessionLocal
from app.models.alert import Alert
from app.models.response_policy import ResponsePolicy
from app.models.response_action import ResponseAction

from app.core import notification_config
from app.services import notifications, playbooks
from app.services.response_management import (
    create_response_request,
    execute_response_request,
)
from app.services.ai_analysis import (
    get_automated_response_recommendation,
)

logger = logging.getLogger(__name__)

# Tests replace this with their own session factory.
automation_session_factory = SessionLocal

# One attacker should produce one block, not one per alert.
TARGET_DEDUP_WINDOW = timedelta(hours=24)

# Every alert is read, so an alert never reaches someone without SEER's
# own reading of it. Raise AI_MINIMUM_SEVERITY only if the model cannot
# keep up on a very busy server.
AI_MINIMUM_SEVERITY = notification_config.AI_MINIMUM_SEVERITY

ACTIVE_OR_DONE_STATUSES = (
    "PENDING_APPROVAL",
    "APPROVED",
    "EXECUTING",
    "SUCCEEDED",
)


def get_value(item, key, default=None):
    """Read a value from either a dictionary or an object."""
    if isinstance(item, dict):
        return item.get(key, default)

    return getattr(item, key, default)


def _matching_policies(
    db: Session,
    alert: Alert,
) -> list[ResponsePolicy]:
    """Enabled policies whose rule and severity match this alert."""

    try:
        severity = int(alert.severity)
    except (TypeError, ValueError):
        return []

    policies = (
        db.query(ResponsePolicy)
        .filter(
            ResponsePolicy.tenant_id == alert.tenant_id,
            ResponsePolicy.enabled.is_(True),
            ResponsePolicy.rule_name.in_(("*", alert.rule_name)),
            ResponsePolicy.minimum_severity <= severity,
        )
        .order_by(ResponsePolicy.id.asc())
        .all()
    )

    # When an organization has both an exact and a wildcard policy
    # for the same action, the exact rule policy wins.
    selected: dict[str, ResponsePolicy] = {}

    for policy in policies:
        current = selected.get(policy.action_name)

        if current is None or (
            current.rule_name == "*" and policy.rule_name != "*"
        ):
            selected[policy.action_name] = policy

    return list(selected.values())


def _already_requested_for_alert(
    db: Session,
    alert: Alert,
    action_name: str,
) -> bool:
    return (
        db.query(ResponseAction.id)
        .filter(
            ResponseAction.tenant_id == alert.tenant_id,
            ResponseAction.alert_id == alert.id,
            ResponseAction.action_name == action_name,
            ResponseAction.source == "AUTOMATED",
        )
        .first()
        is not None
    )


def find_recent_block(
    db: Session,
    tenant_id: int,
    ip: str,
    exclude_id: int | None = None,
) -> ResponseAction | None:
    """A pending or completed block for this IP inside the window."""

    since = datetime.now(timezone.utc) - TARGET_DEDUP_WINDOW

    candidates = (
        db.query(ResponseAction)
        .filter(
            ResponseAction.tenant_id == tenant_id,
            ResponseAction.action_name == "block_ip",
            ResponseAction.status.in_(ACTIVE_OR_DONE_STATUSES),
            ResponseAction.requested_at >= since,
            ResponseAction.id != (exclude_id or -1),
        )
        .order_by(ResponseAction.id.desc())
        .limit(500)
        .all()
    )

    # JSON operators differ between PostgreSQL and SQLite,
    # so the IP comparison happens here.
    for candidate in candidates:
        if (candidate.parameters or {}).get("ip") == ip:
            return candidate

    return None


def _store_ai_reading(db: Session, alert: Alert) -> None:
    """
    Ask the local model what it makes of the alert, once, and keep it.

    Stored on the alert so the dashboard, the email and the text message
    all say the same thing, and so the advice survives the model being
    unavailable later. A failure here is never allowed to stop detection
    or containment.
    """

    if alert.ai_recommendation is not None:
        return

    if int(alert.severity or 0) < AI_MINIMUM_SEVERITY:
        return

    try:
        result = get_automated_response_recommendation(db, alert)
    except Exception:
        logger.exception("AI recommendation failed for alert %s", alert.id)
        return

    if result is None:
        return

    # The model returns a Pydantic object; store plain data.
    alert.ai_recommendation = (
        result.model_dump() if hasattr(result, "model_dump") else dict(result)
    )

    try:
        db.commit()
    except Exception:
        db.rollback()
        logger.exception("Storing the AI reading failed for alert %s", alert.id)


def _ai_context_for(ai_result, action_name: str) -> dict | None:
    recommendations = (
        get_value(ai_result, "recommended_actions", []) or []
        if ai_result
        else []
    )

    match = next(
        (
            item
            for item in recommendations
            if get_value(
                item,
                "action_type",
                get_value(item, "action_name"),
            ) == action_name
        ),
        None,
    )

    if match is None:
        return None

    return {
        "description": get_value(match, "description"),
        "rationale": get_value(match, "rationale"),
        "risk_level": get_value(match, "risk_level"),
        "assessment": get_value(ai_result, "assessment"),
        "confidence": get_value(ai_result, "confidence"),
    }


def evaluate_automated_responses(
    db: Session,
    alert: Alert,
) -> list[dict]:
    """
    Evaluate enabled company policies for an alert.

    Matching policies create response requests.
    Approved requests execute automatically.
    Requests requiring approval remain pending.
    """

    if not alert or not alert.tenant_id:
        return []

    # Contain first, then read and tell. Containment is decided by the
    # company's policies and playbooks, never by the model, so it must not
    # wait for it: on a server without a GPU a reading can take minutes, and
    # an attacker should not be given those minutes. (Wazuh's active
    # response works the same way: rule matched, action taken, no model in
    # the path.) The notice still goes out for every alert, including the
    # ones SEER could not contain by itself, and now it can say what SEER
    # already did.
    try:
        results = _contain(db, alert)
    finally:
        _store_ai_reading(db, alert)
        notifications.send_alert_notice(db, alert)

    return results


def _contain(db: Session, alert: Alert) -> list[dict]:
    """Run the playbook or the matching policies for an alert."""

    # A playbook is a deliberate, ordered answer to this kind of alert, so
    # it takes the alert instead of the single-action policies. Running both
    # would block the same address twice and ask for two approvals.
    runs = playbooks.start_playbooks_for_alert(db, alert)

    if runs:
        return [
            {
                "playbook_run_id": run.id,
                "playbook_id": run.playbook_id,
                "status": run.status,
            }
            for run in runs
        ]

    # 1. Match policies first. Most alerts match none.
    policies = _matching_policies(db, alert)

    if not policies:
        return []

    # 2. Attach SEER's reading to the request when the alert already has
    # one (a repeat of a known alert). A new alert is contained without
    # waiting; its reading is added to the alert right after.
    ai_result = alert.ai_recommendation

    submitted_actions = []

    for policy in policies:
        # 3. Prevent duplicate automated requests for this alert.
        if _already_requested_for_alert(db, alert, policy.action_name):
            continue

        parameters = {
            "trigger": "detection_alert",
            "alert_id": alert.id,
            "policy_id": policy.id,
        }

        ai_context = _ai_context_for(ai_result, policy.action_name)

        if ai_context:
            parameters["ai_recommendation"] = ai_context

        try:
            # 4. Submit through Response Management. This resolves
            # and validates the target (IP, agents, integration).
            response = create_response_request(
                db=db,
                alert_id=alert.id,
                tenant_id=alert.tenant_id,
                action_name=policy.action_name,
                source="AUTOMATED",
                requested_by=None,
                parameters=parameters,
                policy_id=policy.id,
            )

            # 5. Collapse repeat blocks of the same attacker.
            if policy.action_name == "block_ip":
                duplicate = find_recent_block(
                    db,
                    alert.tenant_id,
                    response.parameters.get("ip"),
                    exclude_id=response.id,
                )

                if duplicate is not None:
                    response.status = "CANCELLED"
                    response.error_message = (
                        f"Duplicate of response #{duplicate.id} for "
                        f"the same IP ({duplicate.status})."
                    )
                    response.completed_at = datetime.now(timezone.utc)
                    db.commit()

                    submitted_actions.append({
                        "action": policy.action_name,
                        "response_id": response.id,
                        "status": "CANCELLED",
                        "duplicate_of": duplicate.id,
                    })
                    continue

            # 6. Execute only when Response Management approved it.
            if response.status == "APPROVED":
                response = execute_response_request(
                    db=db,
                    tenant_id=alert.tenant_id,
                    response_action_id=response.id,
                )

            submitted_actions.append({
                "action": policy.action_name,
                "response_id": response.id,
                "status": response.status,
            })

        except HTTPException as exc:
            # Expected refusals: no source IP, protected target,
            # no integration configured, action not implemented.
            db.rollback()

            logger.warning(
                "Automated %s skipped for alert %s (policy %s): %s",
                policy.action_name,
                alert.id,
                policy.id,
                exc.detail,
            )

            submitted_actions.append({
                "action": policy.action_name,
                "policy_id": policy.id,
                "status": "SKIPPED",
                "reason": exc.detail,
            })

        except Exception:
            db.rollback()

            logger.exception(
                "Automated response failed for alert %s, policy %s",
                alert.id,
                policy.id,
            )

            submitted_actions.append({
                "action": policy.action_name,
                "policy_id": policy.id,
                "status": "FAILED",
            })

    return submitted_actions


def run_automated_responses_in_background(
    alert_id: int,
    tenant_id: int,
) -> list[dict]:
    """
    Evaluate policies for an alert in a fresh database session.

    Used after ingestion so the ingesting request never waits for
    the AI model or a containment provider.
    """

    db = automation_session_factory()

    try:
        alert = (
            db.query(Alert)
            .filter(
                Alert.id == alert_id,
                Alert.tenant_id == tenant_id,
            )
            .first()
        )

        if alert is None:
            return []

        results = evaluate_automated_responses(db, alert)

        if results:
            logger.info(
                "Automated response for alert %s: %s",
                alert_id,
                results,
            )

        return results

    except Exception:
        db.rollback()
        logger.exception(
            "Background automated response failed for alert %s",
            alert_id,
        )
        return []

    finally:
        db.close()
