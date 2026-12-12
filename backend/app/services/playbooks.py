"""
Playbooks: ordered response actions, followed by a check that they worked.

A response policy lets SEER take one action on its own. That is enough for
"block this address" but not for an intrusion, where the useful answer is
several actions in order and then a look at whether the attacker actually
went away.

Two things make this safe to run unattended. Each step is an ordinary
response request, so approval rules still apply and a step needing a
decision holds the run until someone makes it. And the run does not claim
success when its steps succeed: it watches the attacker for a few minutes
afterwards, and says so plainly when the activity carried on.
"""

import fnmatch
import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from app.models.alert import Alert
from app.models.event import Event
from app.models.playbook import Playbook, PlaybookRun
from app.models.response_action import ResponseAction
from app.services.audit import record_audit
from app.services.soar.action_registry import ACTION_DEFINITIONS
from app.services.soar.targets import _alert_event

logger = logging.getLogger(__name__)

# A response has ended once it reaches one of these.
FINAL_RESPONSE_STATUSES = {"SUCCEEDED", "FAILED", "REJECTED", "CANCELLED"}

# A run is finished once it reaches one of these.
TERMINAL_STATUSES = {"STOPPED", "CONTINUED", "FAILED", "CANCELLED"}

# Longest a step may sit unapproved before the run is abandoned, so a
# forgotten approval does not leave a run open for ever.
STEP_TIMEOUT_HOURS = 24


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(value: datetime | None) -> datetime | None:
    """Treat a stored datetime without a timezone as UTC."""

    if value is None:
        return None

    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)

    return value.astimezone(timezone.utc)


def validate_steps(steps: object) -> list[dict]:
    """
    Check a playbook's steps before they are saved.

    Rejecting an unknown action here means a run never fails halfway
    through because of a typo made weeks earlier.
    """

    if not isinstance(steps, list) or not steps:
        raise ValueError("A playbook needs at least one step.")

    if len(steps) > 10:
        raise ValueError("A playbook may have at most 10 steps.")

    cleaned: list[dict] = []

    for position, step in enumerate(steps, start=1):
        if not isinstance(step, dict):
            raise ValueError(f"Step {position} is not an object.")

        action = step.get("action")

        if action not in ACTION_DEFINITIONS:
            raise ValueError(f"Step {position} uses an unknown action: {action!r}.")

        parameters = step.get("parameters") or {}

        if not isinstance(parameters, dict):
            raise ValueError(f"Step {position} has parameters that are not an object.")

        auto = bool(step.get("auto_execute"))

        # Only actions that can be undone may run without a person. This is
        # the same rule the response policies follow, enforced here so a
        # playbook cannot be used to get around it.
        if auto and not ACTION_DEFINITIONS[action].auto_executable:
            raise ValueError(
                f"Step {position} ({action}) always needs approval, so it "
                "cannot be set to run unattended."
            )

        cleaned.append(
            {
                "action": action,
                "parameters": parameters,
                "continue_on_failure": bool(step.get("continue_on_failure")),
                "auto_execute": auto,
            }
        )

    return cleaned


def subject_for(db: Session, alert: Alert) -> tuple[str | None, str | None]:
    """
    Who the playbook is acting against, taken from the alert's event.

    The verification needs this to know what to watch. An address is the
    most useful, then the machine, then the account.
    """

    event = _alert_event(db, alert)

    if event is None:
        return (None, None)

    # The machine reached out (a reverse shell, malware calling home): the
    # address it called is the attacker.
    if event.event_type == "network_connection" and event.destination_ip:
        return ("destination_ip", event.destination_ip)

    if event.source_ip:
        return ("source_ip", event.source_ip)

    if event.hostname:
        return ("hostname", event.hostname)

    if event.username:
        return ("username", event.username)

    return (None, None)


# Detection rules whose alerts carry an administrator's own rule name; the
# deduplication key still starts with the rule type, so a library playbook
# written for "repeated_failed_logins" covers every rule of that type.
DETECTION_RULE_TYPES = {
    "repeated_failed_logins", "failed_logins_followed_by_success", "port_scan",
}


def alert_rule_names(alert: Alert) -> set[str]:
    names = {alert.rule_name}
    prefix = (alert.deduplication_key or "").split(":", 1)[0]
    if prefix in DETECTION_RULE_TYPES:
        names.add(prefix)
    return names


def alert_techniques(db: Session, alert: Alert) -> list[str]:
    event = _alert_event(db, alert)
    return [str(item) for item in ((event.mitre_techniques if event else None) or [])]


def match_strength(playbook: Playbook, names: set[str], techniques: list[str]) -> int:
    """
    How specifically a pattern playbook answers an alert: 3 for a rule it
    names exactly, 2 for a wildcard ("persistence:*"), 1 for an ATT&CK
    technique it covers ("T1547" covers "T1547.001"), 0 for none.
    """

    best = 0

    for pattern in playbook.match_rules or []:
        pattern = str(pattern)
        if "*" not in pattern:
            if pattern in names:
                return 3
        elif any(fnmatch.fnmatchcase(name, pattern) for name in names):
            best = max(best, 2)

    for technique in playbook.match_techniques or []:
        technique = str(technique).upper()
        if any(item.upper() == technique or item.upper().startswith(technique + ".") for item in techniques):
            best = max(best, 1)

    return best


def matching_playbooks(db: Session, alert: Alert) -> list[Playbook]:
    """
    The enabled playbooks that should answer this alert, most specific
    first and only one tier of them, so two playbooks never contain the
    same attack twice:

    1. playbooks written for exactly this rule (rule_name),
    2. otherwise the single best pattern playbook (the library's): exact
       rule over wildcard over technique, an administrator's own over the
       library's,
    3. otherwise the catch-alls (rule_name "*" without patterns).
    """

    candidates = (
        db.query(Playbook)
        .filter(
            Playbook.tenant_id == alert.tenant_id,
            Playbook.enabled.is_(True),
            Playbook.minimum_severity <= alert.severity,
        )
        .order_by(Playbook.id.asc())
        .all()
    )

    def is_pattern(item: Playbook) -> bool:
        return bool(item.match_rules or item.match_techniques)

    exact = [item for item in candidates if not is_pattern(item) and item.rule_name == alert.rule_name]
    if exact:
        return exact

    names = alert_rule_names(alert)
    techniques = alert_techniques(db, alert)
    scored = [
        (match_strength(item, names, techniques), item.library_key is None, -item.id, item)
        for item in candidates
        if is_pattern(item)
    ]
    scored = [entry for entry in scored if entry[0] > 0]
    if scored:
        return [max(scored, key=lambda entry: entry[:3])[3]]

    return [item for item in candidates if not is_pattern(item) and item.rule_name == "*"]


def start_playbooks_for_alert(db: Session, alert: Alert) -> list[PlaybookRun]:
    """Begin a run for every playbook this alert matches."""

    if not alert or not alert.tenant_id:
        return []

    runs: list[PlaybookRun] = []

    for playbook in matching_playbooks(db, alert):
        if not playbook.steps:
            continue

        # One run per playbook per alert. Without this, a re-detection of
        # the same alert would block the same address twice.
        existing = (
            db.query(PlaybookRun)
            .filter(
                PlaybookRun.playbook_id == playbook.id,
                PlaybookRun.alert_id == alert.id,
            )
            .first()
        )

        if existing is not None:
            continue

        kind, value = subject_for(db, alert)

        run = PlaybookRun(
            tenant_id=alert.tenant_id,
            playbook_id=playbook.id,
            alert_id=alert.id,
            status="RUNNING",
            step_index=0,
            step_results=[],
            subject_kind=kind,
            subject_value=value,
        )

        db.add(run)
        db.flush()

        record_audit(
            db=db,
            tenant_id=alert.tenant_id,
            actor_user_id=None,
            action="PLAYBOOK_STARTED",
            target_type="playbook_run",
            target_id=str(run.id),
            details={
                "playbook": playbook.name,
                "alert_id": alert.id,
                "steps": len(playbook.steps),
            },
        )

        db.commit()
        _launch_step(db, run, playbook, alert)
        runs.append(run)

    return runs


def _record_step(run: PlaybookRun, entry: dict) -> None:
    """Append to the run's step log (a new list, so SQLAlchemy sees it)."""

    run.step_results = list(run.step_results or []) + [entry]


def _launch_step(
    db: Session,
    run: PlaybookRun,
    playbook: Playbook,
    alert: Alert,
) -> None:
    """
    Create the response request for the run's current step.

    Imported here rather than at module level: response management imports
    the action handlers, which import this module for the completion hook.
    """

    from app.services.response_management import (
        create_response_request,
        execute_response_request,
    )

    steps = playbook.steps or []

    if run.step_index >= len(steps):
        _begin_verification(db, run, playbook)
        return

    step = steps[run.step_index]
    action = step.get("action")

    parameters = dict(step.get("parameters") or {})
    parameters.update(
        {
            "trigger": "playbook",
            "alert_id": alert.id,
            "playbook_run_id": run.id,
            "playbook_step": run.step_index,
        }
    )

    try:
        response = create_response_request(
            db=db,
            alert_id=alert.id,
            tenant_id=run.tenant_id,
            action_name=action,
            source="AUTOMATED",
            requested_by=None,
            parameters=parameters,
            # The playbook is what authorized this action, so it is passed
            # instead of a policy.
            playbook_id=playbook.id,
            auto_execute=bool(step.get("auto_execute")),
        )
    except Exception as exc:
        # A step that cannot even be requested (no target, no integration)
        # is a failed step, not a crashed playbook.
        logger.warning(
            "Playbook run %s could not request %s: %s", run.id, action, exc
        )

        _record_step(
            run,
            {
                "step": run.step_index,
                "action": action,
                "status": "NOT_REQUESTED",
                "error": str(exc)[:500],
            },
        )

        _after_step(db, run, playbook, alert, succeeded=False, step=step)
        return

    _record_step(
        run,
        {
            "step": run.step_index,
            "action": action,
            "status": response.status,
            "response_action_id": response.id,
        },
    )

    # A step awaiting a decision holds the run. The two-person rule is not
    # something a playbook gets to skip.
    if response.status == "PENDING_APPROVAL":
        run.status = "WAITING_APPROVAL"
    else:
        run.status = "RUNNING"

    db.commit()

    # A step that needs no decision (or that the playbook may run unattended)
    # is carried out now. Leaving it APPROVED would mean nothing happens until
    # someone presses "execute", which defeats the point of a playbook.
    # Finishing the response advances the run (on_response_finished), and an
    # agent command advances it later, when the device reports back.
    if response.status == "APPROVED":
        try:
            execute_response_request(db, run.tenant_id, response.id)
        except Exception:
            db.rollback()
            logger.exception("Playbook run %s could not execute step %s", run.id, run.step_index)


def _after_step(
    db: Session,
    run: PlaybookRun,
    playbook: Playbook,
    alert: Alert,
    succeeded: bool,
    step: dict,
) -> None:
    """Move to the next step, or stop the run if this one failed."""

    if not succeeded and not step.get("continue_on_failure"):
        _finish_run(
            db,
            run,
            "FAILED",
            f"Step {run.step_index + 1} ({step.get('action')}) did not "
            "succeed, and the playbook does not continue past it.",
        )
        return

    run.step_index += 1
    db.commit()

    _launch_step(db, run, playbook, alert)


def on_response_finished(db: Session, response: ResponseAction) -> None:
    """
    Advance the playbook run that owns a response, if any.

    Called wherever a response reaches a final state, so a playbook moves
    on whether the step was executed, rejected or reported by an agent.
    """

    parameters = response.parameters or {}
    run_id = parameters.get("playbook_run_id")

    if not run_id:
        return

    # Only a final answer moves the run. An approval is not one: the step
    # still has to be carried out, and treating APPROVED as "did not
    # succeed" used to end the run the moment someone approved it.
    if response.status not in FINAL_RESPONSE_STATUSES:
        return

    run = (
        db.query(PlaybookRun)
        .filter(
            PlaybookRun.id == int(run_id),
            PlaybookRun.tenant_id == response.tenant_id,
        )
        .first()
    )

    if run is None or run.status in TERMINAL_STATUSES or run.status == "VERIFYING":
        return

    playbook = db.get(Playbook, run.playbook_id)
    alert = db.get(Alert, run.alert_id)

    if playbook is None or alert is None:
        return

    steps = playbook.steps or []

    if run.step_index >= len(steps):
        return

    step = steps[run.step_index]

    # Keep the log honest about how the step actually ended. Copies, not
    # the stored dicts: changed in place, the JSON column compares equal to
    # itself and the new status is never saved.
    results = [dict(entry) for entry in (run.step_results or [])]

    for entry in results:
        if entry.get("response_action_id") == response.id:
            entry["status"] = response.status
            entry["error"] = response.error_message

    run.step_results = results

    if response.status == "REJECTED":
        _finish_run(
            db,
            run,
            "CANCELLED",
            f"Step {run.step_index + 1} ({response.action_name}) was "
            "rejected, so the playbook stopped.",
        )
        return

    _after_step(
        db,
        run,
        playbook,
        alert,
        succeeded=response.status == "SUCCEEDED",
        step=step,
    )


def _begin_verification(db: Session, run: PlaybookRun, playbook: Playbook) -> None:
    """
    All steps are done. Decide whether to watch for further activity.

    Without a subject there is nothing to watch, and without a wait time
    the organization has asked not to check.
    """

    if playbook.verify_minutes <= 0 or not run.subject_value:
        _finish_run(
            db,
            run,
            "STOPPED",
            "All steps completed. No check was configured, so whether the "
            "attack stopped is unknown.",
        )
        return

    finished = _now()
    run.status = "VERIFYING"
    run.steps_finished_at = finished
    run.verify_after = finished + timedelta(minutes=playbook.verify_minutes)
    db.commit()


def _finish_run(db: Session, run: PlaybookRun, status: str, outcome: str) -> None:
    run.status = status
    run.outcome = outcome
    run.finished_at = _now()
    run.verify_after = None

    record_audit(
        db=db,
        tenant_id=run.tenant_id,
        actor_user_id=None,
        action=f"PLAYBOOK_{status}",
        target_type="playbook_run",
        target_id=str(run.id),
        details={"alert_id": run.alert_id, "outcome": outcome},
    )

    db.commit()


def _activity_since(db: Session, run: PlaybookRun, since: datetime) -> int:
    """How many events the subject has produced since the steps finished."""

    query = db.query(Event).filter(
        Event.tenant_id == run.tenant_id,
        Event.timestamp > since,
    )

    column = {
        "source_ip": Event.source_ip,
        "destination_ip": Event.destination_ip,
        "hostname": Event.hostname,
        "username": Event.username,
    }.get(run.subject_kind or "")

    if column is None:
        return 0

    query = query.filter(column == run.subject_value)

    # A machine or an account produces ordinary events all the time, so
    # for those only a repeat of what raised the alert counts: the same
    # kind of event, at least as serious. A malware program that comes
    # back and connects out again counts; the user opening email does not.
    if run.subject_kind in ("hostname", "username"):
        alert = db.get(Alert, run.alert_id)
        original = _alert_event(db, alert) if alert is not None else None

        if original is not None:
            query = query.filter(
                Event.event_type == original.event_type,
                Event.severity >= max(3, int(original.severity or 0)),
            )

    return query.count()


def verify_run(db: Session, run: PlaybookRun) -> PlaybookRun:
    """
    Check whether the attack stopped, and say so either way.

    "The response succeeded" and "the attack stopped" are different
    claims. This makes the second one, which is the one that matters.
    """

    playbook = db.get(Playbook, run.playbook_id)
    waited = playbook.verify_minutes if playbook else 0

    # Count only what happened after the steps finished, so the activity
    # that raised the alert is not held against the response.
    since = _aware(run.steps_finished_at) or _aware(run.started_at)
    count = _activity_since(db, run, since)

    if count == 0:
        _finish_run(
            db,
            run,
            "STOPPED",
            f"No further activity from {run.subject_value} in the "
            f"{waited} minutes after the playbook ran.",
        )
        return run

    _finish_run(
        db,
        run,
        "CONTINUED",
        f"{run.subject_value} produced {count} more events in the "
        f"{waited} minutes after the playbook ran. The response did not "
        "stop the activity, so someone needs to look at this.",
    )

    _raise_ineffective_alert(db, run, count, waited)

    return run


def _raise_ineffective_alert(
    db: Session,
    run: PlaybookRun,
    count: int,
    waited: int,
) -> None:
    """
    Raise an alert when a response did not stop the activity.

    A silent "CONTINUED" on a run nobody opens is no use: this is the one
    case where automation has run out of ideas and must say so loudly.
    """

    original = db.get(Alert, run.alert_id)

    alert = Alert(
        tenant_id=run.tenant_id,
        event_id=original.event_id if original else None,
        previous_alert_id=run.alert_id,
        alert_type="SENTINEL",
        source="sentinel",
        deduplication_key=f"playbook_ineffective:{run.id}",
        rule_name="playbook_response_ineffective",
        title=f"Response did not stop activity from {run.subject_value}",
        description=(
            f"A playbook ran against {run.subject_value} and its steps "
            f"completed, but {count} further events arrived in the next "
            f"{waited} minutes. Automated response has done what it can; "
            "this needs a person."
        ),
        severity=5,
        status="OPEN",
        detected_at=_now(),
    )

    db.add(alert)
    db.commit()


def run_due_verifications(db: Session, now: datetime | None = None) -> list[PlaybookRun]:
    """Check every run whose waiting time is up. Called by the scheduler."""

    current = now or _now()

    due = (
        db.query(PlaybookRun)
        .filter(
            PlaybookRun.status == "VERIFYING",
            PlaybookRun.verify_after.isnot(None),
            PlaybookRun.verify_after <= current,
        )
        .order_by(PlaybookRun.id.asc())
        .limit(100)
        .all()
    )

    checked = []

    for run in due:
        try:
            checked.append(verify_run(db, run))
        except Exception:
            db.rollback()
            logger.exception("Verifying playbook run %s failed", run.id)

    return checked


def expire_stalled_runs(db: Session, now: datetime | None = None) -> int:
    """
    Abandon runs whose step has waited too long for a decision.

    An approval nobody gives should not leave a run open indefinitely,
    reporting a response in progress that is not coming.
    """

    current = now or _now()
    cutoff = current - timedelta(hours=STEP_TIMEOUT_HOURS)

    stalled = (
        db.query(PlaybookRun)
        .filter(
            PlaybookRun.status == "WAITING_APPROVAL",
            PlaybookRun.started_at <= cutoff,
        )
        .all()
    )

    for run in stalled:
        _finish_run(
            db,
            run,
            "CANCELLED",
            f"No decision was made within {STEP_TIMEOUT_HOURS} hours, so "
            "the playbook stopped waiting.",
        )

    return len(stalled)
