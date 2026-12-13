"""Deleting alerts: who may, what goes with them, and what is never pulled out from under work."""

from datetime import datetime, timedelta, timezone

from app.models.alert import Alert
from app.models.audit_log import AuditLog
from app.models.event import Event
from app.models.incident import Incident
from app.models.incident_alert import IncidentAlert
from app.models.investigation_note import InvestigationNote
from app.models.playbook import PlaybookRun
from app.models.response_action import ResponseAction
from app.models.response_approval import ResponseApproval
from tests.test_playbooks import env, make_alert, make_playbook  # noqa: F401

NOW = datetime.now(timezone.utc)


def delete(client, headers, ids):
    return client.post("/api/v1/alerts/delete", headers=headers, json={"ids": ids})


def count(Session, model, **filters):
    session = Session()
    try:
        return session.query(model).filter_by(**filters).count()
    finally:
        session.close()


def test_an_administrator_deletes_selected_alerts(env):
    client, login, Session = env
    session = Session()
    first, second, third = (make_alert(session) for _ in range(3))
    ids, third_id = [first.id, second.id], third.id
    session.close()

    response = delete(client, login("org_admin@a.test"), ids)

    assert response.status_code == 200
    assert response.json()["deleted"] == 2
    assert count(Session, Alert) == 1
    assert count(Session, Alert, id=third_id) == 1


def test_only_administrators_may_delete(env):
    client, login, Session = env
    session = Session()
    alert = make_alert(session)
    alert_id = alert.id
    session.close()

    assert delete(client, login("analyst@a.test"), [alert_id]).status_code == 403
    assert count(Session, Alert, id=alert_id) == 1


def test_another_organization_s_alerts_are_never_touched(env):
    client, login, Session = env
    session = Session()
    theirs = make_alert(session, tenant_id=2)
    theirs_id = theirs.id
    session.close()

    body = delete(client, login("org_admin@a.test"), [theirs_id]).json()

    assert body["deleted"] == 0
    assert body["kept"] == [{"id": theirs_id, "reason": "No such alert."}]
    assert count(Session, Alert, id=theirs_id) == 1


def test_what_belongs_to_the_alert_goes_with_it_but_the_event_stays(env):
    client, login, Session = env
    session = Session()
    playbook = make_playbook(session)
    alert = make_alert(session)
    event_id = alert.event_id
    closed = Incident(tenant_id=1, title="Done", description="d", severity=4, priority="HIGH", status="CLOSED")
    session.add(closed)
    session.flush()
    session.add_all([
        IncidentAlert(tenant_id=1, incident_id=closed.id, alert_id=alert.id),
        InvestigationNote(tenant_id=1, alert_id=alert.id, author_user_id=1, note="looked at it"),
        PlaybookRun(tenant_id=1, playbook_id=playbook.id, alert_id=alert.id, status="COMPLETED",
                    step_index=0, step_results=[], subject_kind="source_ip", subject_value="45.33.32.156"),
    ])
    finished = ResponseAction(tenant_id=1, alert_id=alert.id, action_name="agent_block_ip",
                              source="AUTOMATED", status="SUCCEEDED", parameters={})
    session.add(finished)
    session.flush()
    session.add(ResponseApproval(tenant_id=1, response_action_id=finished.id, reviewer_id=1, decision="APPROVED"))
    # A later alert that recurred from this one.
    later = make_alert(session)
    later.previous_alert_id = alert.id
    session.commit()
    alert_id, later_id, closed_id = alert.id, later.id, closed.id
    session.close()

    assert delete(client, login("org_admin@a.test"), [alert_id]).json()["deleted"] == 1

    for model in (InvestigationNote, PlaybookRun, ResponseAction, IncidentAlert):
        assert count(Session, model, alert_id=alert_id) == 0, model.__name__
    assert count(Session, ResponseApproval) == 0
    assert count(Session, Incident, id=closed_id) == 1
    assert count(Session, Event, id=event_id) == 1

    session = Session()
    assert session.get(Alert, later_id).previous_alert_id is None
    session.close()


def test_alerts_that_work_still_depends_on_are_kept_with_a_reason(env):
    client, login, Session = env
    session = Session()
    playbook = make_playbook(session)
    in_incident, waiting, running, free = (make_alert(session) for _ in range(4))
    incident = Incident(tenant_id=1, title="Live", description="d", severity=5, priority="HIGH", status="INVESTIGATING")
    session.add(incident)
    session.flush()
    session.add_all([
        IncidentAlert(tenant_id=1, incident_id=incident.id, alert_id=in_incident.id),
        ResponseAction(tenant_id=1, alert_id=waiting.id, action_name="agent_lock_account",
                       source="AUTOMATED", status="PENDING_APPROVAL", parameters={}),
        PlaybookRun(tenant_id=1, playbook_id=playbook.id, alert_id=running.id, status="WAITING_APPROVAL",
                    step_index=0, step_results=[], subject_kind="source_ip", subject_value="45.33.32.156"),
    ])
    session.commit()
    ids = [in_incident.id, waiting.id, running.id, free.id]
    session.close()

    body = delete(client, login("org_admin@a.test"), ids).json()

    assert body["deleted_ids"] == [ids[3]]
    reasons = {row["id"]: row["reason"] for row in body["kept"]}
    assert "incident" in reasons[ids[0]]
    assert "approval" in reasons[ids[1]]
    assert "playbook" in reasons[ids[2]]
    assert count(Session, Alert) == 3


def test_deleting_is_written_to_the_audit_log(env):
    client, login, Session = env
    session = Session()
    alert = make_alert(session)
    alert.title = "Brute force from 45.33.32.156"
    session.commit()
    alert_id = alert.id
    session.close()

    delete(client, login("org_admin@a.test"), [alert_id])

    session = Session()
    entry = session.query(AuditLog).filter(AuditLog.action == "ALERTS_DELETED").one()
    assert entry.details["count"] == 1
    assert entry.details["alerts"][0]["title"] == "Brute force from 45.33.32.156"
    session.close()


def test_clearing_old_resolved_alerts(env):
    client, login, Session = env
    session = Session()
    old_resolved, new_resolved, old_open = (make_alert(session) for _ in range(3))
    old_resolved.status, old_resolved.detected_at = "RESOLVED", NOW - timedelta(days=40)
    new_resolved.status, new_resolved.detected_at = "RESOLVED", NOW - timedelta(days=2)
    old_open.detected_at = NOW - timedelta(days=40)
    session.commit()
    keep = {new_resolved.id, old_open.id}
    session.close()

    body = client.post(
        "/api/v1/alerts/delete-resolved",
        headers=login("org_admin@a.test"),
        json={"older_than_days": 30},
    ).json()

    assert body == {"deleted": 1, "kept": 0}
    session = Session()
    assert {alert.id for alert in session.query(Alert)} == keep
    session.close()


def test_the_list_reports_its_total_and_filters_by_minimum_severity(env):
    client, login, Session = env
    session = Session()
    for severity in (2, 3, 4, 5, 5):
        make_alert(session, severity=severity)
    session.close()

    response = client.get("/api/v1/alerts/?min_severity=4", headers=login("analyst@a.test"))

    assert response.headers["X-Total-Count"] == "3"
    assert sorted(alert["severity"] for alert in response.json()) == [4, 5, 5]
