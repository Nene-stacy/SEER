"""
Telling people what SEER found, and what it wants permission to do.

SEER is built for organizations with no security team, so nobody is
watching the dashboard. A finding that reaches no one did nothing, and a
containment waiting for approval that nobody knows about is worse than
none: SEER has decided what to do and then sat on it.

Two rules keep this from becoming noise, which is the thing that gets a
security product muted:

  * Only Medium severity and above, and each recipient can raise their
    own threshold.
  * A cap per recipient per hour. Over that, messages are recorded as
    SUPPRESSED rather than sent, and the findings stay in the dashboard.

Sending never raises. A mail server being down must not stop SEER
detecting or containing anything.
"""

import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from app.core import notification_config as config
from app.models.alert import Alert
from app.models.notification import NotificationDelivery, NotificationRecipient
from app.models.response_action import ResponseAction
from app.services.notification_channels import send_email, send_sms

logger = logging.getLogger(__name__)

SEVERITY_WORDS = {5: "Critical", 4: "High", 3: "Medium", 2: "Low", 1: "Info"}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def severity_word(value: int | None) -> str:
    return SEVERITY_WORDS.get(int(value or 0), "Unknown")


def _link(path: str) -> str:
    """A link people can open, when the server has been told its address."""

    if not config.PUBLIC_URL:
        return ""

    # The dashboard lives at /app; the site's root is the public landing page.
    return f"{config.PUBLIC_URL}/app{path}"


def recipients_for(
    db: Session,
    tenant_id: int,
    severity: int,
    kind: str,
) -> list[NotificationRecipient]:
    """Everyone in this organization who wants to hear about this."""

    query = db.query(NotificationRecipient).filter(
        NotificationRecipient.tenant_id == tenant_id,
        NotificationRecipient.enabled.is_(True),
        NotificationRecipient.minimum_severity <= severity,
    )

    if kind == "ALERT":
        query = query.filter(NotificationRecipient.on_alert.is_(True))
    elif kind == "APPROVAL":
        query = query.filter(NotificationRecipient.on_approval.is_(True))

    return query.order_by(NotificationRecipient.id.asc()).all()


def _already_sent(db: Session, recipient_id: int, kind: str, alert_id: int) -> bool:
    """
    Has this person already been told about this alert?

    An alert is re-detected as an attack continues, and each recurrence
    should not be another message.
    """

    return (
        db.query(NotificationDelivery)
        .filter(
            NotificationDelivery.recipient_id == recipient_id,
            NotificationDelivery.kind == kind,
            NotificationDelivery.alert_id == alert_id,
            NotificationDelivery.status == "SENT",
        )
        .first()
        is not None
    )


def _over_hourly_cap(db: Session, recipient_id: int) -> bool:
    sent = (
        db.query(NotificationDelivery)
        .filter(
            NotificationDelivery.recipient_id == recipient_id,
            NotificationDelivery.status == "SENT",
            NotificationDelivery.created_at > _now() - timedelta(hours=1),
        )
        .count()
    )

    return sent >= config.MAX_MESSAGES_PER_HOUR


def _record(
    db: Session,
    recipient: NotificationRecipient,
    kind: str,
    channel: str,
    status: str,
    error: str | None = None,
    alert_id: int | None = None,
    response_action_id: int | None = None,
) -> None:
    db.add(
        NotificationDelivery(
            tenant_id=recipient.tenant_id,
            recipient_id=recipient.id,
            kind=kind,
            channel=channel,
            alert_id=alert_id,
            response_action_id=response_action_id,
            status=status,
            error=error,
        )
    )


def _deliver(
    db: Session,
    recipient: NotificationRecipient,
    kind: str,
    subject: str,
    body: str,
    short: str,
    alert_id: int | None = None,
    response_action_id: int | None = None,
) -> None:
    """Send to every address this recipient has, and record each attempt."""

    if recipient.email:
        error = send_email(recipient.email, subject, body)
        _record(
            db,
            recipient,
            kind,
            "email",
            "FAILED" if error else "SENT",
            error,
            alert_id,
            response_action_id,
        )

    if recipient.phone:
        error = send_sms(recipient.phone, short)
        _record(
            db,
            recipient,
            kind,
            "sms",
            "FAILED" if error else "SENT",
            error,
            alert_id,
            response_action_id,
        )


def _advice(alert: Alert) -> str:
    """
    The AI's reading of the alert, as plain text for an email or a message.

    Written defensively: the stored shape comes from a model, and an older
    alert may have been saved by an earlier version of it.
    """

    data = alert.ai_recommendation or {}

    if not isinstance(data, dict):
        return ""

    parts = []

    summary = data.get("summary")

    if summary:
        parts.append(f"SEER's reading of it: {str(summary).strip()}")

    assessment = data.get("assessment")
    confidence = data.get("confidence")

    if assessment:
        line = f"Assessment: {str(assessment).replace('_', ' ')}"

        if isinstance(confidence, (int, float)):
            line += f" (confidence {round(float(confidence) * 100)}%)"

        parts.append(line)

    steps = data.get("recommended_actions") or []

    if isinstance(steps, list) and steps:
        readable = []

        for step in steps[:5]:
            if isinstance(step, dict):
                what = step.get("description") or step.get("action_type") or ""
                why = step.get("rationale") or ""

                if what:
                    readable.append(f"  - {what}" + (f"\n    Why: {why}" if why else ""))
            else:
                readable.append(f"  - {step}")

        if readable:
            parts.append("What SEER suggests:\n" + "\n".join(readable))

    text = "\n\n".join(parts)

    if text:
        text += (
            "\n\nThis reading comes from a local AI model and is advice, not "
            "a decision. Check it against the evidence in SEER."
        )

    return text


def send_alert_notice(db: Session, alert: Alert) -> int:
    """
    Tell people about a finding. Returns how many messages were sent.

    Never raises: this runs on the detection path.
    """

    try:
        if alert is None or alert.severity is None:
            return 0

        if int(alert.severity) < config.DEFAULT_MINIMUM_SEVERITY:
            return 0

        people = recipients_for(db, alert.tenant_id, int(alert.severity), "ALERT")

        if not people:
            return 0

        word = severity_word(alert.severity)
        link = _link(f"/alerts/{alert.id}")
        advice = _advice(alert)

        subject = f"[SEER {word}] {alert.title}"

        body = (
            f"SEER found something on your systems.\n\n"
            f"What: {alert.title}\n"
            f"Severity: {word}\n"
            f"When: {alert.detected_at:%d %b %Y %H:%M} UTC\n\n"
            f"{alert.description or ''}\n"
        )

        if advice:
            body += f"\n{advice}\n"

        if link:
            body += f"\nOpen it in SEER: {link}\n"

        body += (
            "\nYou are receiving this because you are listed for "
            f"{severity_word(config.DEFAULT_MINIMUM_SEVERITY)} and above "
            "notifications in SEER."
        )

        short = f"SEER {word}: {alert.title}"[:300]

        sent = 0

        for recipient in people:
            if _already_sent(db, recipient.id, "ALERT", alert.id):
                continue

            if _over_hourly_cap(db, recipient.id):
                _record(
                    db,
                    recipient,
                    "ALERT",
                    "email" if recipient.email else "sms",
                    "SUPPRESSED",
                    "Over the hourly limit; the finding is in the dashboard.",
                    alert.id,
                )
                continue

            _deliver(db, recipient, "ALERT", subject, body, short, alert_id=alert.id)
            sent += 1

        db.commit()

        return sent

    except Exception:
        db.rollback()
        logger.exception("Sending alert notices failed for alert %s", getattr(alert, "id", None))
        return 0


def send_approval_request(db: Session, response: ResponseAction) -> int:
    """
    Tell people SEER wants to act and needs a decision.

    This is the one that matters most: until someone answers, the
    containment does not happen.
    """

    try:
        if response is None or response.status != "PENDING_APPROVAL":
            return 0

        alert = db.get(Alert, response.alert_id) if response.alert_id else None
        severity = int(alert.severity) if alert and alert.severity else 5

        people = recipients_for(db, response.tenant_id, severity, "APPROVAL")

        if not people:
            return 0

        word = severity_word(severity)
        parameters = response.parameters or {}
        target = (
            parameters.get("ip")
            or parameters.get("user")
            or parameters.get("path")
            or (f"process {parameters['pid']}" if parameters.get("pid") else "")
            or parameters.get("device")
            or ""
        )
        action = response.action_name.replace("_", " ")
        link = _link("/response-management")

        subject = f"[SEER] Permission needed: {action}"

        body = (
            "SEER wants to contain an attack and needs someone to approve it.\n\n"
            f"Proposed action: {action}{f' on {target}' if target else ''}\n"
            f"Why: {alert.title if alert else 'a detection'}\n"
            f"Severity: {word}\n\n"
            "Nothing has happened yet. It will only run once a person "
            "approves it, and the approver must be someone other than "
            "whoever requested it.\n"
        )

        if alert is not None:
            advice = _advice(alert)

            if advice:
                body += f"\n{advice}\n"

        if link:
            body += f"\nApprove or reject it here: {link}\n"

        short = f"SEER needs approval: {action}{f' on {target}' if target else ''}"[:300]

        sent = 0

        for recipient in people:
            if _over_hourly_cap(db, recipient.id):
                _record(
                    db,
                    recipient,
                    "APPROVAL",
                    "email" if recipient.email else "sms",
                    "SUPPRESSED",
                    "Over the hourly limit; the request is in the dashboard.",
                    response.alert_id,
                    response.id,
                )
                continue

            _deliver(
                db,
                recipient,
                "APPROVAL",
                subject,
                body,
                short,
                alert_id=response.alert_id,
                response_action_id=response.id,
            )
            sent += 1

        db.commit()

        return sent

    except Exception:
        db.rollback()
        logger.exception(
            "Sending approval requests failed for response %s",
            getattr(response, "id", None),
        )
        return 0


def send_test_message(db: Session, recipient: NotificationRecipient) -> dict:
    """
    Prove an address works, now, rather than at three in the morning.

    Returns what happened per channel so the admin sees the gateway's own
    reason for a refusal.
    """

    results: dict[str, str] = {}

    if recipient.email:
        error = send_email(
            recipient.email,
            "[SEER] Test message",
            "This is a test from SEER. If you received it, SEER can reach "
            "you by email when it finds something.",
        )
        results["email"] = error or "sent"
        _record(db, recipient, "TEST", "email", "FAILED" if error else "SENT", error)

    if recipient.phone:
        error = send_sms(
            recipient.phone,
            "SEER test message. If you got this, SEER can reach you by text.",
        )
        results["sms"] = error or "sent"
        _record(db, recipient, "TEST", "sms", "FAILED" if error else "SENT", error)

    db.commit()

    return results
