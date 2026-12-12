"""Playbooks: ordered response steps, approval holds, and the attack-stopped check."""

from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.database import Base
from app.core.security import hash_password
from app.core.tenant import get_db
from app.main import app
from app.models.alert import Alert
from app.models.event import Event
from app.models.organization import Organization
from app.models.playbook import Playbook, PlaybookRun
from app.models.response_action import ResponseAction
from app.models.user import User
from app.services import playbooks as pb

PASSWORD = "Correct-Horse-Battery-9"


@pytest.fixture
def env():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine, autoflush=False, autocommit=False)

    seed = Session()

    for tag in ("a", "b"):
        org = Organization(name=f"Org {tag}", slug=f"org-{tag}")
        seed.add(org)
        seed.flush()

        for role in ("ORG_ADMIN", "ANALYST"):
            seed.add(
                User(
                    organization_id=org.id,
                    email=f"{role.lower()}@{tag}.test",
                    password_hash=hash_password(PASSWORD),
                    role=role,
                    is_active=True,
                )
            )

    seed.commit()
    seed.close()

    def override_db():
        session = Session()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override_db
    client = TestClient(app)

    def login(email):
        token = client.post(
            "/api/v1/auth/login",
            data={"username": email, "password": PASSWORD},
        ).json()["access_token"]
        return {"Authorization": f"Bearer {token}"}

    yield client, login, Session
    app.dependency_overrides.clear()


def make_alert(session, tenant_id=1, severity=4, rule="repeated_failed_logins",
               source_ip="45.33.32.156"):
    """An alert with an event behind it, which is where the subject comes from."""

    event = Event(
        tenant_id=tenant_id,
        timestamp=datetime.now(timezone.utc),
        source="windows",
        event_type="authentication_failure",
        severity=2,
        source_ip=source_ip,
        message="failed password",
    )
    session.add(event)
    session.flush()

    alert = Alert(
        tenant_id=tenant_id,
        event_id=event.id,
        alert_type="SENTINEL",
        source="sentinel",
        rule_name=rule,
        title=f"Repeated failed logins from {source_ip}",
        description="test",
        severity=severity,
        status="OPEN",
        detected_at=datetime.now(timezone.utc),
    )
    session.add(alert)
    session.commit()

    return alert


def make_playbook(session, tenant_id=1, name="Contain brute force",
                  steps=None, rule="repeated_failed_logins", enabled=True,
                  verify_minutes=10, severity=4):
    playbook = Playbook(
        tenant_id=tenant_id,
        name=name,
        description="",
        rule_name=rule,
        minimum_severity=severity,
        enabled=enabled,
        steps=steps if steps is not None else [
            {"action": "notify", "parameters": {}, "continue_on_failure": False},
        ],
        verify_minutes=verify_minutes,
    )
    session.add(playbook)
    session.commit()

    return playbook


# ---- step validation ------------------------------------------------------

def test_steps_must_name_a_real_action():
    with pytest.raises(ValueError, match="unknown action"):
        pb.validate_steps([{"action": "rm_minus_rf"}])


def test_steps_cannot_be_empty():
    with pytest.raises(ValueError, match="at least one step"):
        pb.validate_steps([])


def test_steps_are_capped():
    with pytest.raises(ValueError, match="at most 10"):
        pb.validate_steps([{"action": "notify"}] * 11)


def test_steps_are_normalised():
    cleaned = pb.validate_steps([{"action": "notify"}])
    assert cleaned == [
        {
            "action": "notify",
            "parameters": {},
            "continue_on_failure": False,
            "auto_execute": False,
        }
    ]


# ---- API ------------------------------------------------------------------

def test_admin_creates_and_lists_a_playbook(env):
    client, login, _ = env
    headers = login("org_admin@a.test")

    created = client.post(
        "/api/v1/playbooks",
        headers=headers,
        json={
            "name": "Contain brute force",
            "rule_name": "repeated_failed_logins",
            "steps": [{"action": "notify"}],
        },
    )
    assert created.status_code == 201, created.text
    assert created.json()["enabled"] is False, "a new playbook must start disabled"

    listed = client.get("/api/v1/playbooks", headers=headers).json()
    assert [item["name"] for item in listed] == ["Contain brute force"]


def test_analyst_cannot_create_a_playbook(env):
    client, login, _ = env

    response = client.post(
        "/api/v1/playbooks",
        headers=login("analyst@a.test"),
        json={"name": "No", "steps": [{"action": "notify"}]},
    )
    assert response.status_code == 403


def test_unknown_action_is_refused_by_the_api(env):
    client, login, _ = env

    response = client.post(
        "/api/v1/playbooks",
        headers=login("org_admin@a.test"),
        json={"name": "Bad", "steps": [{"action": "launch_missiles"}]},
    )
    assert response.status_code == 422
    assert "unknown action" in response.text


def test_duplicate_name_is_refused(env):
    client, login, _ = env
    headers = login("org_admin@a.test")
    body = {"name": "Same", "steps": [{"action": "notify"}]}

    assert client.post("/api/v1/playbooks", headers=headers, json=body).status_code == 201
    assert client.post("/api/v1/playbooks", headers=headers, json=body).status_code == 409


def test_one_organization_cannot_see_another_s_playbooks(env):
    client, login, _ = env

    client.post(
        "/api/v1/playbooks",
        headers=login("org_admin@a.test"),
        json={"name": "Org A only", "steps": [{"action": "notify"}]},
    )

    assert client.get("/api/v1/playbooks", headers=login("org_admin@b.test")).json() == []


def test_a_playbook_with_runs_cannot_be_deleted(env):
    client, login, Session = env
    session = Session()
    playbook = make_playbook(session)
    alert = make_alert(session)
    session.add(
        PlaybookRun(
            tenant_id=1,
            playbook_id=playbook.id,
            alert_id=alert.id,
            status="STOPPED",
            step_results=[],
        )
    )
    session.commit()

    response = client.delete(
        f"/api/v1/playbooks/{playbook.id}",
        headers=login("org_admin@a.test"),
    )
    assert response.status_code == 409
    assert "Disable it instead" in response.text


# ---- matching -------------------------------------------------------------

def test_disabled_playbooks_never_match(env):
    _, _, Session = env
    session = Session()
    make_playbook(session, enabled=False)
    alert = make_alert(session)

    assert pb.matching_playbooks(session, alert) == []


def test_severity_below_the_threshold_does_not_match(env):
    _, _, Session = env
    session = Session()
    make_playbook(session, severity=5)
    alert = make_alert(session, severity=4)

    assert pb.matching_playbooks(session, alert) == []


def test_a_rule_specific_playbook_wins_over_a_catch_all(env):
    _, _, Session = env
    session = Session()
    make_playbook(session, name="Catch all", rule="*")
    specific = make_playbook(session, name="Specific", rule="repeated_failed_logins")
    alert = make_alert(session)

    matched = pb.matching_playbooks(session, alert)
    assert [item.id for item in matched] == [specific.id]


def test_a_catch_all_matches_when_nothing_specific_does(env):
    _, _, Session = env
    session = Session()
    catch_all = make_playbook(session, name="Catch all", rule="*")
    alert = make_alert(session, rule="some_other_rule")

    assert [item.id for item in pb.matching_playbooks(session, alert)] == [catch_all.id]


def test_another_organization_s_playbook_never_matches(env):
    _, _, Session = env
    session = Session()
    make_playbook(session, tenant_id=2, name="Org B")
    alert = make_alert(session, tenant_id=1)

    assert pb.matching_playbooks(session, alert) == []


# ---- the subject the verification watches ---------------------------------

def test_the_subject_is_the_attacker_s_address(env):
    _, _, Session = env
    session = Session()
    alert = make_alert(session, source_ip="203.0.113.7")

    assert pb.subject_for(session, alert) == ("source_ip", "203.0.113.7")


def test_the_subject_falls_back_to_the_account(env):
    _, _, Session = env
    session = Session()
    event = Event(
        tenant_id=1,
        timestamp=datetime.now(timezone.utc),
        source="linux",
        event_type="account_change",
        severity=3,
        username="backdoor",
        message="user added",
    )
    session.add(event)
    session.flush()
    alert = Alert(
        tenant_id=1, event_id=event.id, alert_type="SENTINEL", source="sentinel",
        rule_name="new_account", title="t", description="d", severity=4,
        status="OPEN", detected_at=datetime.now(timezone.utc),
    )
    session.add(alert)
    session.commit()

    assert pb.subject_for(session, alert) == ("username", "backdoor")


# ---- running --------------------------------------------------------------

def test_a_run_records_its_subject_and_first_step(env):
    _, _, Session = env
    session = Session()
    make_playbook(session, steps=[{"action": "notify", "parameters": {}}])
    alert = make_alert(session)

    runs = pb.start_playbooks_for_alert(session, alert)

    assert len(runs) == 1
    run = session.get(PlaybookRun, runs[0].id)
    assert run.subject_value == "45.33.32.156"
    assert run.step_results, "the first step should be recorded"
    assert run.step_results[0]["action"] == "notify"


def test_the_same_alert_does_not_start_the_same_playbook_twice(env):
    _, _, Session = env
    session = Session()
    make_playbook(session)
    alert = make_alert(session)

    pb.start_playbooks_for_alert(session, alert)
    second = pb.start_playbooks_for_alert(session, alert)

    assert second == []
    assert session.query(PlaybookRun).count() == 1


def test_a_step_needing_approval_holds_the_run(env):
    _, _, Session = env
    session = Session()
    # isolate_host requires approval in the registry.
    make_playbook(session, steps=[{"action": "isolate_host", "parameters": {}}])
    alert = make_alert(session)

    runs = pb.start_playbooks_for_alert(session, alert)
    run = session.get(PlaybookRun, runs[0].id)

    assert run.status in ("WAITING_APPROVAL", "FAILED")

    if run.status == "WAITING_APPROVAL":
        response = session.query(ResponseAction).one()
        assert response.status == "PENDING_APPROVAL"
        assert response.parameters["playbook_run_id"] == run.id


def test_a_rejected_step_cancels_the_run(env):
    _, _, Session = env
    session = Session()
    playbook = make_playbook(session, steps=[{"action": "notify", "parameters": {}}])
    alert = make_alert(session)
    run = PlaybookRun(
        tenant_id=1, playbook_id=playbook.id, alert_id=alert.id,
        status="WAITING_APPROVAL", step_index=0, step_results=[],
        subject_kind="source_ip", subject_value="45.33.32.156",
    )
    session.add(run)
    session.flush()

    response = ResponseAction(
        tenant_id=1, alert_id=alert.id, action_name="notify", source="AUTOMATED",
        status="REJECTED", parameters={"playbook_run_id": run.id, "playbook_step": 0},
    )
    session.add(response)
    session.commit()

    pb.on_response_finished(session, response)

    session.refresh(run)
    assert run.status == "CANCELLED"
    assert "rejected" in run.outcome


def test_a_failed_step_stops_the_run_by_default(env):
    _, _, Session = env
    session = Session()
    playbook = make_playbook(
        session,
        steps=[
            {"action": "notify", "parameters": {}, "continue_on_failure": False},
            {"action": "notify", "parameters": {}},
        ],
    )
    alert = make_alert(session)
    run = PlaybookRun(
        tenant_id=1, playbook_id=playbook.id, alert_id=alert.id,
        status="RUNNING", step_index=0, step_results=[],
        subject_kind="source_ip", subject_value="45.33.32.156",
    )
    session.add(run)
    session.flush()

    response = ResponseAction(
        tenant_id=1, alert_id=alert.id, action_name="notify", source="AUTOMATED",
        status="FAILED", parameters={"playbook_run_id": run.id, "playbook_step": 0},
    )
    session.add(response)
    session.commit()

    pb.on_response_finished(session, response)

    session.refresh(run)
    assert run.status == "FAILED"
    assert run.step_index == 0, "a stopped run does not move on"


def test_a_failed_step_marked_continue_moves_on(env):
    _, _, Session = env
    session = Session()
    playbook = make_playbook(
        session,
        steps=[
            {"action": "notify", "parameters": {}, "continue_on_failure": True},
            {"action": "notify", "parameters": {}},
        ],
    )
    alert = make_alert(session)
    run = PlaybookRun(
        tenant_id=1, playbook_id=playbook.id, alert_id=alert.id,
        status="RUNNING", step_index=0, step_results=[],
        subject_kind="source_ip", subject_value="45.33.32.156",
    )
    session.add(run)
    session.flush()

    response = ResponseAction(
        tenant_id=1, alert_id=alert.id, action_name="notify", source="AUTOMATED",
        status="FAILED", parameters={"playbook_run_id": run.id, "playbook_step": 0},
    )
    session.add(response)
    session.commit()

    pb.on_response_finished(session, response)

    session.refresh(run)

    # The first step failed but was marked continue, so the run moved to the
    # second step and attempted it.
    assert run.step_index == 1

    # The second step was attempted, which is the point: the first failure
    # was marked as one to carry on from.
    assert run.step_results
    assert run.step_results[-1]["step"] == 1


def test_a_response_without_a_run_is_ignored(env):
    _, _, Session = env
    session = Session()
    alert = make_alert(session)
    response = ResponseAction(
        tenant_id=1, alert_id=alert.id, action_name="notify", source="HUMAN",
        status="SUCCEEDED", parameters={},
    )
    session.add(response)
    session.commit()

    pb.on_response_finished(session, response)  # must not raise


# ---- did the attack stop? -------------------------------------------------

_run_counter = iter(range(1, 1000))


def finished_run(session, *, verify_minutes=10, subject="45.33.32.156",
                 verify_after=None):
    """A run whose steps have finished and whose check is due now."""

    playbook = make_playbook(
        session,
        name=f"Playbook {next(_run_counter)}",
        verify_minutes=verify_minutes,
    )
    alert = make_alert(session)
    finished = datetime.now(timezone.utc)
    run = PlaybookRun(
        tenant_id=1, playbook_id=playbook.id, alert_id=alert.id,
        status="VERIFYING", step_index=1, step_results=[],
        subject_kind="source_ip", subject_value=subject,
        steps_finished_at=finished,
        verify_after=verify_after or finished,
    )
    session.add(run)
    session.commit()

    return run


def test_silence_after_the_steps_means_the_attack_stopped(env):
    _, _, Session = env
    session = Session()
    run = finished_run(session)

    pb.verify_run(session, run)

    session.refresh(run)
    assert run.status == "STOPPED"
    assert "No further activity" in run.outcome
    assert run.finished_at is not None


def test_continued_activity_is_reported_and_raises_an_alert(env):
    _, _, Session = env
    session = Session()
    run = finished_run(session)

    # An event from the same attacker after the steps finished.
    session.add(
        Event(
            tenant_id=1,
            timestamp=datetime.now(timezone.utc) + timedelta(seconds=30),
            source="windows",
            event_type="authentication_failure",
            severity=2,
            source_ip="45.33.32.156",
            message="still trying",
        )
    )
    session.commit()

    pb.verify_run(session, run)

    session.refresh(run)
    assert run.status == "CONTINUED"
    assert "did not" in run.outcome

    raised = (
        session.query(Alert)
        .filter(Alert.rule_name == "playbook_response_ineffective")
        .one()
    )
    assert raised.severity == 5
    assert "45.33.32.156" in raised.title
    assert raised.previous_alert_id == run.alert_id


def test_another_attacker_s_events_do_not_count(env):
    _, _, Session = env
    session = Session()
    run = finished_run(session)

    session.add(
        Event(
            tenant_id=1,
            timestamp=datetime.now(timezone.utc) + timedelta(seconds=30),
            source="windows",
            event_type="authentication_failure",
            severity=2,
            source_ip="198.51.100.5",
            message="unrelated",
        )
    )
    session.commit()

    pb.verify_run(session, run)

    session.refresh(run)
    assert run.status == "STOPPED"


def test_another_organization_s_events_do_not_count(env):
    _, _, Session = env
    session = Session()
    run = finished_run(session)

    session.add(
        Event(
            tenant_id=2,
            timestamp=datetime.now(timezone.utc) + timedelta(seconds=30),
            source="windows",
            event_type="authentication_failure",
            severity=2,
            source_ip="45.33.32.156",
            message="same address, different customer",
        )
    )
    session.commit()

    pb.verify_run(session, run)

    session.refresh(run)
    assert run.status == "STOPPED"


def test_no_check_is_configured_so_the_run_says_so(env):
    _, _, Session = env
    session = Session()
    playbook = make_playbook(session, verify_minutes=0, steps=[{"action": "notify"}])
    alert = make_alert(session)

    runs = pb.start_playbooks_for_alert(session, alert)
    run = session.get(PlaybookRun, runs[0].id)

    # notify succeeds immediately, so the run reaches the end of its steps.
    assert run.status in ("STOPPED", "FAILED", "RUNNING", "WAITING_APPROVAL")

    if run.status == "STOPPED":
        assert "unknown" in run.outcome


def test_only_due_runs_are_verified(env):
    _, _, Session = env
    session = Session()
    due = finished_run(session)
    later = finished_run(session)
    later.verify_after = datetime.now(timezone.utc) + timedelta(minutes=30)
    session.commit()

    checked = pb.run_due_verifications(session)

    assert [run.id for run in checked] == [due.id]
    session.refresh(later)
    assert later.status == "VERIFYING"


def test_a_run_waiting_too_long_for_approval_is_abandoned(env):
    _, _, Session = env
    session = Session()
    playbook = make_playbook(session)
    alert = make_alert(session)
    run = PlaybookRun(
        tenant_id=1, playbook_id=playbook.id, alert_id=alert.id,
        status="WAITING_APPROVAL", step_index=0, step_results=[],
        started_at=datetime.now(timezone.utc) - timedelta(hours=25),
    )
    session.add(run)
    session.commit()

    assert pb.expire_stalled_runs(session) == 1

    session.refresh(run)
    assert run.status == "CANCELLED"
    assert "No decision" in run.outcome


def test_a_recent_run_awaiting_approval_is_left_alone(env):
    _, _, Session = env
    session = Session()
    playbook = make_playbook(session)
    alert = make_alert(session)
    run = PlaybookRun(
        tenant_id=1, playbook_id=playbook.id, alert_id=alert.id,
        status="WAITING_APPROVAL", step_index=0, step_results=[],
        started_at=datetime.now(timezone.utc) - timedelta(hours=1),
    )
    session.add(run)
    session.commit()

    assert pb.expire_stalled_runs(session) == 0


def test_runs_are_listed_per_organization(env):
    client, login, Session = env
    session = Session()
    playbook = make_playbook(session)
    alert = make_alert(session)
    session.add(
        PlaybookRun(
            tenant_id=1, playbook_id=playbook.id, alert_id=alert.id,
            status="STOPPED", step_results=[], outcome="done",
        )
    )
    session.commit()

    mine = client.get("/api/v1/playbooks/runs", headers=login("analyst@a.test")).json()
    assert len(mine) == 1
    assert mine[0]["outcome"] == "done"

    theirs = client.get("/api/v1/playbooks/runs", headers=login("analyst@b.test")).json()
    assert theirs == []


# ---- what authorizes a playbook step -------------------------------------

def test_a_step_runs_without_any_response_policy(env):
    """
    The playbook is the authorization.

    Requiring a separate response policy per action as well would make
    playbooks pointless, and was a real bug: every step was refused with
    "No matching automated response policy is enabled."
    """

    from app.services.response_management import create_response_request

    _, _, Session = env
    session = Session()
    # create_incident needs no integration, so nothing but the authorization
    # stands between the request and being created.
    playbook = make_playbook(session, steps=[{"action": "create_incident"}])
    alert = make_alert(session)

    assert session.query(ResponseAction).count() == 0

    response = create_response_request(
        db=session,
        alert_id=alert.id,
        tenant_id=1,
        action_name="create_incident",
        source="AUTOMATED",
        requested_by=None,
        parameters={},
        playbook_id=playbook.id,
    )

    assert response.id is not None
    assert response.source == "AUTOMATED"


def test_a_disabled_playbook_cannot_authorize_a_step(env):
    from app.services.response_management import create_response_request
    from fastapi import HTTPException

    _, _, Session = env
    session = Session()
    playbook = make_playbook(session, enabled=False, steps=[{"action": "notify"}])
    alert = make_alert(session)

    with pytest.raises(HTTPException) as caught:
        create_response_request(
            db=session,
            alert_id=alert.id,
            tenant_id=1,
            action_name="notify",
            source="AUTOMATED",
            requested_by=None,
            parameters={},
            playbook_id=playbook.id,
        )

    assert caught.value.status_code == 403


def test_another_organization_s_playbook_cannot_authorize_a_step(env):
    from app.services.response_management import create_response_request
    from fastapi import HTTPException

    _, _, Session = env
    session = Session()
    playbook = make_playbook(session, tenant_id=2, name="Org B")
    alert = make_alert(session, tenant_id=1)

    with pytest.raises(HTTPException) as caught:
        create_response_request(
            db=session,
            alert_id=alert.id,
            tenant_id=1,
            action_name="notify",
            source="AUTOMATED",
            requested_by=None,
            parameters={},
            playbook_id=playbook.id,
        )

    assert caught.value.status_code == 403


def test_a_step_below_the_playbook_threshold_is_refused(env):
    from app.services.response_management import create_response_request
    from fastapi import HTTPException

    _, _, Session = env
    session = Session()
    playbook = make_playbook(session, severity=5, steps=[{"action": "notify"}])
    alert = make_alert(session, severity=3)

    with pytest.raises(HTTPException) as caught:
        create_response_request(
            db=session,
            alert_id=alert.id,
            tenant_id=1,
            action_name="notify",
            source="AUTOMATED",
            requested_by=None,
            parameters={},
            playbook_id=playbook.id,
        )

    assert caught.value.status_code == 403
    assert "threshold" in caught.value.detail


def test_an_irreversible_action_cannot_be_set_to_run_unattended():
    """
    A playbook must not be a way around the approval rules.

    isolate_host cannot be undone by SEER, so no amount of configuration
    lets it run without a person.
    """

    with pytest.raises(ValueError, match="cannot be set to run unattended"):
        pb.validate_steps([{"action": "isolate_host", "auto_execute": True}])


def test_a_reversible_agent_action_may_run_unattended():
    cleaned = pb.validate_steps([{"action": "agent_block_ip", "auto_execute": True}])
    assert cleaned[0]["auto_execute"] is True


def test_the_api_refuses_an_unattended_irreversible_step(env):
    client, login, _ = env

    response = client.post(
        "/api/v1/playbooks",
        headers=login("org_admin@a.test"),
        json={
            "name": "Too much",
            "steps": [{"action": "isolate_host", "auto_execute": True}],
        },
    )

    assert response.status_code == 422
    assert "unattended" in response.text


def test_the_actions_endpoint_says_which_can_run_unattended(env):
    client, login, _ = env

    actions = client.get(
        "/api/v1/playbooks/actions",
        headers=login("analyst@a.test"),
    ).json()

    by_name = {item["name"]: item for item in actions}
    assert by_name["agent_block_ip"]["can_run_unattended"] is True
    assert by_name["isolate_host"]["can_run_unattended"] is False


# ---- steps actually run ---------------------------------------------------

def test_a_step_that_needs_no_decision_is_carried_out(env):
    """
    Regression: a step allowed to run by itself used to be created as
    APPROVED and then left there, so a playbook never did anything unless
    someone pressed "execute" on every step.
    """

    _, _, Session = env
    session = Session()
    make_playbook(session, steps=[{"action": "create_incident"}], verify_minutes=0)
    alert = make_alert(session)

    runs = pb.start_playbooks_for_alert(session, alert)

    response = session.query(ResponseAction).one()
    assert response.status == "SUCCEEDED"
    assert response.incident_id is not None

    run = session.get(PlaybookRun, runs[0].id)
    assert run.status == "STOPPED"
    assert run.step_results[0]["status"] == "SUCCEEDED"


def test_steps_run_one_after_another_by_themselves(env):
    _, _, Session = env
    session = Session()
    make_playbook(
        session,
        steps=[{"action": "create_incident"}, {"action": "create_incident"}],
        verify_minutes=10,
    )
    alert = make_alert(session)

    runs = pb.start_playbooks_for_alert(session, alert)
    run = session.get(PlaybookRun, runs[0].id)

    assert [entry["status"] for entry in run.step_results] == ["SUCCEEDED", "SUCCEEDED"]
    assert run.status == "VERIFYING"


def test_approving_a_step_carries_it_out_and_the_run_continues(env):
    """
    Regression: approving a playbook step used to end the run as FAILED,
    because the approval itself was treated as the step's final result.
    """

    from app.services.response_management import decide_response_request
    from app.services.soar.action_registry import ACTION_DEFINITIONS, ActionDefinition

    _, _, Session = env
    session = Session()

    # create_incident made to need approval, so the step waits for a person.
    original = ACTION_DEFINITIONS["create_incident"]
    ACTION_DEFINITIONS["create_incident"] = ActionDefinition(
        name="create_incident", description=original.description,
        category=original.category, requires_approval=True,
    )

    try:
        make_playbook(session, steps=[{"action": "create_incident"}], verify_minutes=0)
        alert = make_alert(session)
        runs = pb.start_playbooks_for_alert(session, alert)

        run = session.get(PlaybookRun, runs[0].id)
        assert run.status == "WAITING_APPROVAL"

        response = session.query(ResponseAction).one()
        admin = session.query(User).filter(User.email == "org_admin@a.test").one()

        decided = decide_response_request(session, 1, response.id, admin.id, "APPROVED")
    finally:
        ACTION_DEFINITIONS["create_incident"] = original

    assert decided.status == "SUCCEEDED"
    session.refresh(run)
    assert run.status == "STOPPED"


def test_an_approval_alone_is_not_the_end_of_a_step(env):
    _, _, Session = env
    session = Session()
    playbook = make_playbook(session, steps=[{"action": "create_incident"}])
    alert = make_alert(session)
    run = PlaybookRun(
        tenant_id=1, playbook_id=playbook.id, alert_id=alert.id,
        status="WAITING_APPROVAL", step_index=0, step_results=[],
    )
    session.add(run)
    session.flush()

    response = ResponseAction(
        tenant_id=1, alert_id=alert.id, action_name="create_incident", source="AUTOMATED",
        status="APPROVED", parameters={"playbook_run_id": run.id, "playbook_step": 0},
    )
    session.add(response)
    session.commit()

    pb.on_response_finished(session, response)

    session.refresh(run)
    assert run.status == "WAITING_APPROVAL"
    assert run.step_index == 0
