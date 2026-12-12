"""Responding to attacks through the SEER agent."""

import base64
import json
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import HTTPException
from sqlalchemy import select

from app.models.agent_command import AgentCommand
from app.models.alert import Alert
from app.models.data_source import DataSource
from app.models.event import Event
from app.models.response_action import ResponseAction
from app.models.response_policy import ResponsePolicy
from app.models.user import User
from app.services import agent_commands
from app.services.agent_commands import canonical, public_key_b64
from app.services.automated_response import evaluate_automated_responses
from app.services.response_management import (
    create_response_request,
    decide_response_request,
    execute_response_request,
)
from tests.test_agent import PASSWORD, add_device, env, key  # noqa: F401
from app.core.security import hash_password

ATTACKER = "45.33.32.156"


def now():
    return datetime.now(timezone.utc)


class World:
    """A tenant with a live agent device, an event and an alert."""

    def __init__(self, client, admin, Session, tag="a", ready=True, mode="live"):
        self.client, self.admin, self.Session, self.tag = client, admin, Session, tag
        self.device = add_device(client, admin(tag), name=f"web-{tag}")
        self.headers = key(self.device)
        self.db = Session()

        self.source = self.db.get(DataSource, self.device["id"])
        self.tenant = self.source.organization_id
        self.source.response_mode = mode
        self.db.commit()

        if ready:
            self.heartbeat(ready=True)

        # A second administrator, so one person can approve another's request.
        approver = User(
            organization_id=self.tenant, email=f"second@{tag}.test",
            password_hash=hash_password(PASSWORD), role="ORG_ADMIN", is_active=True,
        )
        self.db.add(approver)
        self.db.commit()
        self.approver = approver.id

        event = Event(
            tenant_id=self.tenant, timestamp=now(), source="agent", event_type="authentication_failure",
            severity=3, source_ip=ATTACKER, username="alice", data_source_id=self.source.id,
        )
        self.db.add(event)
        self.db.flush()

        alert = Alert(
            tenant_id=self.tenant, event_id=event.id, alert_type="detection", source="sentinel",
            rule_name="repeated_failed_logins", title="Repeated failed logins", description="x",
            severity=4, status="OPEN", detected_at=now(),
        )
        self.db.add(alert)
        self.db.commit()
        self.alert = alert.id

    def heartbeat(self, ready=True, sessions=None):
        body = {"version": "0.3.0", "hostname": "web", "response": {"ready": ready}}
        if sessions is not None:
            body["sessions"] = sessions
        assert self.client.post("/api/v1/agent/heartbeat", headers=self.headers, json=body).status_code == 200
        self.db.expire_all()

    def request(self, action, source="HUMAN", **parameters):
        return create_response_request(
            self.db, self.tenant, action, self.alert, source,
            parameters=parameters, requested_by=self.approver if source == "HUMAN" else None,
        )

    def approve_and_run(self, response):
        other = self.db.query(User).filter(User.organization_id == self.tenant, User.id != self.approver).first()
        decide_response_request(self.db, self.tenant, response.id, other.id, "APPROVED")
        return execute_response_request(self.db, self.tenant, response.id)

    def poll(self):
        commands = self.client.post("/api/v1/agent/commands/poll", headers=self.headers).json()["commands"]
        for command in commands:
            command["payload"] = json.loads(command["signed"])
        return commands

    def report(self, command_id, outcome="ok", message="done", headers=None):
        return self.client.post(
            f"/api/v1/agent/commands/{command_id}/result", headers=headers or self.headers,
            json={"outcome": outcome, "message": message},
        )


@pytest.fixture
def world(env):
    client, admin, Session = env
    w = World(client, admin, Session)
    yield w
    w.db.close()


def test_full_flow_request_approve_deliver_sign_report(world):
    response = world.request("agent_block_ip")
    assert response.status == "PENDING_APPROVAL"
    assert response.parameters["ip"] == ATTACKER and response.parameters["duration_seconds"] == 3600

    response = world.approve_and_run(response)
    assert response.status == "EXECUTING" and response.execution_result["pending"] is True

    commands = world.poll()
    assert len(commands) == 1
    command = commands[0]
    payload = json.loads(command["signed"])

    assert payload["action"] == "block_ip" and payload["args"]["ip"] == ATTACKER
    assert payload["device"] == world.device["key_prefix"] and payload["dry_run"] is False
    assert payload["tenant"] == world.tenant
    assert payload["expires"] > payload["issued"]

    # The agent's helper can verify the signature with SEER's public key alone.
    public = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64()))
    public.verify(base64.b64decode(command["signature"]), command["signed"].encode())

    tampered = dict(payload, args={"ip": "8.8.8.8", "duration_seconds": 3600})
    with pytest.raises(Exception):
        public.verify(base64.b64decode(command["signature"]), canonical(tampered))

    assert world.report(command["id"]).json()["status"] == "SUCCEEDED"
    world.db.expire_all()
    done = world.db.get(ResponseAction, response.id)
    assert done.status == "SUCCEEDED" and done.execution_result["agent_result"]["message"] == "done"


def test_signing_key_is_public_and_matches(world):
    body = world.client.get("/api/v1/agent/signing-key").json()
    assert body["algorithm"] == "ed25519" and body["public_key"] == public_key_b64()


def test_a_command_cannot_be_reused_for_another_device_and_reports_are_idempotent(world):
    response = world.approve_and_run(world.request("agent_block_ip"))
    command = world.poll()[0]

    other = add_device(world.client, world.admin("a"), name="web-other")
    assert world.client.post("/api/v1/agent/commands/poll", headers=key(other)).json()["commands"] == []
    assert world.report(command["id"], headers=key(other)).status_code == 404

    assert world.report(command["id"]).status_code == 200
    assert world.report(command["id"], outcome="failed", message="late").json()["status"] == "SUCCEEDED"


def test_other_organizations_cannot_see_or_finish_a_command(env):
    client, admin, Session = env
    a = World(client, admin, Session, "a")
    b = World(client, admin, Session, "b")

    a.approve_and_run(a.request("agent_block_ip"))
    command = a.poll()[0]

    assert b.poll() == []
    assert b.report(command["id"]).status_code == 404
    assert b.report(command["id"], headers=b.headers).status_code == 404
    a.db.close(); b.db.close()


def test_response_must_be_switched_on_and_the_agent_online_and_capable(env):
    client, admin, Session = env

    off = World(client, admin, Session, "a", mode="off")
    with pytest.raises(HTTPException) as error:
        off.request("agent_block_ip")
    assert "switched off" in error.value.detail

    no_helper = World(client, admin, Session, "b", ready=False)
    no_helper.heartbeat(ready=False)
    with pytest.raises(HTTPException) as error:
        no_helper.request("agent_block_ip")
    assert "helper is not installed" in error.value.detail

    no_helper.heartbeat(ready=True)
    source = no_helper.db.get(DataSource, no_helper.source.id)
    source.last_heartbeat_at = now() - timedelta(minutes=10)
    no_helper.db.commit()
    with pytest.raises(HTTPException) as error:
        no_helper.request("agent_block_ip")
    assert "offline" in error.value.detail
    off.db.close(); no_helper.db.close()


def test_practice_mode_is_signed_as_a_dry_run_and_cannot_be_undone(env):
    client, admin, Session = env
    world = World(client, admin, Session, "a", mode="practice")

    response = world.approve_and_run(world.request("agent_block_ip"))
    command = world.poll()[0]
    assert command["payload"]["dry_run"] is True

    world.report(command["id"], message="would block 45.33.32.156")
    world.db.expire_all()
    done = world.db.get(ResponseAction, response.id)
    assert done.status == "SUCCEEDED" and done.execution_result["dry_run"] is True

    with pytest.raises(HTTPException) as error:
        agent_commands.undo_response(world.db, done, None)
    assert error.value.status_code == 409
    world.db.close()


def test_unsafe_targets_are_refused(world):
    for bad in ("127.0.0.1", "169.254.1.1", "not-an-ip"):
        with pytest.raises(HTTPException):
            world.request("agent_block_ip", ip=bad)

    # The agent's own address, as SEER sees it.
    world.source.last_seen_ip = "198.51.100.77"
    world.db.commit()
    with pytest.raises(HTTPException) as error:
        world.request("agent_block_ip", ip="198.51.100.77")
    assert "monitored agent" in error.value.detail

    with pytest.raises(HTTPException):
        world.request("agent_lock_account", user="root")
    with pytest.raises(HTTPException):
        world.request("agent_lock_account", user="bad name; rm -rf /")
    with pytest.raises(HTTPException):
        world.request("agent_end_session", user="alice")  # no session known


def test_end_session_finds_the_users_live_session(world):
    world.heartbeat(sessions=[
        {"user": "alice", "tty": "pts/3", "remote_ip": ATTACKER, "pid": 4242, "since": 1},
        {"user": "bob", "tty": "pts/4", "remote_ip": "10.0.0.2", "pid": 4300, "since": 2},
    ])
    response = world.request("agent_end_session")
    assert response.parameters["user"] == "alice" and response.parameters["tty"] == "pts/3" and response.parameters["pid"] == 4242

    world.approve_and_run(response)
    payload = world.poll()[0]["payload"]
    assert payload["action"] == "end_session" and payload["args"] == {"user": "alice", "tty": "pts/3", "pid": 4242}


def test_lock_account_carries_user_and_duration(world):
    response = world.approve_and_run(world.request("agent_lock_account", duration_seconds=100))
    args = world.poll()[0]["payload"]["args"]
    assert args == {"user": "alice", "duration_seconds": 100}
    assert response.status == "EXECUTING"


def test_undo_queues_the_reverse_and_marks_the_original(world):
    response = world.approve_and_run(world.request("agent_block_ip"))
    first = world.poll()[0]
    world.report(first["id"])

    world.db.expire_all()
    agent_commands.undo_response(world.db, world.db.get(ResponseAction, response.id), world.approver)

    undo = world.poll()[0]
    assert undo["payload"]["action"] == "unblock_ip" and undo["payload"]["args"] == {"ip": ATTACKER}
    world.report(undo["id"])

    world.db.expire_all()
    assert world.db.get(AgentCommand, first["id"]).undone_at is not None
    with pytest.raises(HTTPException) as error:
        agent_commands.undo_response(world.db, world.db.get(ResponseAction, response.id), None)
    assert error.value.status_code == 409


def test_undo_still_works_after_response_is_switched_off(world):
    response = world.approve_and_run(world.request("agent_block_ip"))
    world.report(world.poll()[0]["id"])

    world.source.response_mode = "off"
    world.db.commit()

    agent_commands.undo_response(world.db, world.db.get(ResponseAction, response.id), None)
    assert world.poll()[0]["payload"]["action"] == "unblock_ip"


def test_agent_reports_an_automatic_expiry(world):
    world.approve_and_run(world.request("agent_block_ip"))
    command = world.poll()[0]
    world.report(command["id"])

    assert world.report(command["id"], outcome="undone", message="block expired").status_code == 200
    world.db.expire_all()
    assert world.db.get(AgentCommand, command["id"]).undone_at is not None


def test_unrun_commands_expire_and_fail_the_response(world):
    response = world.approve_and_run(world.request("agent_block_ip"))
    command = world.db.query(AgentCommand).one()
    command.expires_at = now() - timedelta(seconds=1)
    world.db.commit()

    assert world.poll() == []
    world.db.expire_all()
    assert world.db.get(AgentCommand, command.id).status == "EXPIRED"
    failed = world.db.get(ResponseAction, response.id)
    assert failed.status == "FAILED" and "expired" in failed.error_message


def test_refused_or_failed_by_the_helper_fails_the_response(world):
    response = world.approve_and_run(world.request("agent_block_ip"))
    world.report(world.poll()[0]["id"], outcome="refused", message="protected address")
    world.db.expire_all()
    done = world.db.get(ResponseAction, response.id)
    assert done.status == "FAILED" and "protected" in done.error_message


def test_policy_can_let_seer_act_by_itself_but_only_for_safe_actions(world):
    world.db.add(ResponsePolicy(
        tenant_id=world.tenant, action_name="agent_block_ip", rule_name="*",
        enabled=True, auto_execute=True, minimum_severity=4,
    ))
    world.db.add(ResponsePolicy(
        tenant_id=world.tenant, action_name="disable_account", rule_name="*",
        enabled=True, auto_execute=True, minimum_severity=4,
    ))
    world.db.commit()

    alert = world.db.get(Alert, world.alert)
    results = evaluate_automated_responses(world.db, alert)
    by_action = {item["action"]: item for item in results}

    assert by_action["agent_block_ip"]["status"] == "EXECUTING"
    assert world.poll()[0]["payload"]["action"] == "block_ip"
    # Not implemented / not auto-executable actions never skip the human.
    assert by_action.get("disable_account", {}).get("status") in (None, "SKIPPED", "PENDING_APPROVAL")


def test_policy_without_auto_execute_still_waits_for_a_human(world):
    world.db.add(ResponsePolicy(
        tenant_id=world.tenant, action_name="agent_block_ip", rule_name="*",
        enabled=True, auto_execute=False, minimum_severity=4,
    ))
    world.db.commit()

    results = evaluate_automated_responses(world.db, world.db.get(Alert, world.alert))
    assert results[0]["status"] == "PENDING_APPROVAL"
    assert world.poll() == []


def test_hourly_limit_stops_runaway_automation(world):
    for index in range(agent_commands.MAX_COMMANDS_PER_HOUR):
        agent_commands.create_command(world.db, world.source, "unblock_ip", {"ip": f"45.33.32.{index + 1}"})
    world.db.commit()

    with pytest.raises(HTTPException) as error:
        agent_commands.create_command(world.db, world.source, "block_ip", {"ip": ATTACKER})
    assert error.value.status_code == 429


def test_unknown_actions_and_arguments_cannot_be_signed(world):
    for action, args in (("run_shell", {"cmd": "id"}), ("block_ip", {"ip": ATTACKER, "cmd": "id"})):
        with pytest.raises(HTTPException):
            agent_commands.create_command(world.db, world.source, action, args)


def test_response_mode_endpoint_is_admin_only_and_audited(env):
    client, admin, Session = env
    device = add_device(client, admin("a"))
    url = f"/api/v1/data-sources/{device['id']}/response-mode"

    assert client.put(url, headers=admin("a"), json={"mode": "bogus"}).status_code == 422
    changed = client.put(url, headers=admin("a"), json={"mode": "practice"})
    assert changed.status_code == 200 and changed.json()["response_mode"] == "practice"

    assert client.put(url, headers=admin("b"), json={"mode": "live"}).status_code == 404
    assert client.put(url, json={"mode": "live"}).status_code in (401, 403)

    other = add_device(client, admin("a"), product="linux_server", name="plain")
    assert client.put(f"/api/v1/data-sources/{other['id']}/response-mode", headers=admin("a"), json={"mode": "live"}).status_code == 422


def test_non_agent_keys_cannot_use_command_endpoints(env):
    client, admin, _ = env
    plain = add_device(client, admin("a"), product="linux_server", name="plain")
    assert client.post("/api/v1/agent/commands/poll", headers=key(plain)).status_code in (401, 403)
    assert client.post("/api/v1/agent/commands/poll").status_code == 401


def test_undo_endpoint_is_scoped_to_the_organization(env):
    client, admin, Session = env
    a = World(client, admin, Session, "a")
    response = a.approve_and_run(a.request("agent_block_ip"))
    a.report(a.poll()[0]["id"])

    assert client.post(f"/api/v1/responses/{response.id}/undo", headers=admin("b")).status_code == 404
    assert client.post(f"/api/v1/responses/{response.id}/undo", headers=admin("a")).status_code == 200
    assert a.poll()[0]["payload"]["action"] == "unblock_ip"
    a.db.close()


# ---------------------------------------------------------
# Windows devices
# ---------------------------------------------------------


def windows_heartbeat(world):
    body = {"version": "0.4.0", "hostname": "FINANCE-PC", "os": "Windows 11 Pro", "response": {"ready": True}}
    assert world.client.post("/api/v1/agent/heartbeat", headers=world.headers, json=body).status_code == 200
    world.db.expire_all()


def test_windows_sign_out_needs_no_linux_session_list(world):
    """Windows has no utmp; the agent finds the user's sessions itself."""
    windows_heartbeat(world)

    response = world.request("agent_end_session")
    assert response.parameters["user"] == "alice"
    assert response.parameters["tty"] == "" and response.parameters["pid"] == 0

    world.approve_and_run(response)
    payload = world.poll()[0]["payload"]
    assert payload["action"] == "end_session"
    assert payload["args"] == {"user": "alice", "tty": "", "pid": 0}


def test_windows_sign_out_can_name_one_session_and_refuses_junk(world):
    windows_heartbeat(world)

    assert world.request("agent_end_session", tty="3").parameters["tty"] == "3"

    with pytest.raises(HTTPException):
        world.request("agent_end_session", tty="1 & shutdown /s")


def test_windows_builtin_accounts_are_never_locked(world):
    windows_heartbeat(world)

    for builtin in ("Administrator", "guest", "DefaultAccount"):
        with pytest.raises(HTTPException) as error:
            world.request("agent_lock_account", user=builtin)
        assert "built-in" in error.value.detail


def test_windows_block_is_signed_like_any_other(world):
    windows_heartbeat(world)

    world.approve_and_run(world.request("agent_block_ip"))
    payload = world.poll()[0]["payload"]
    assert payload["action"] == "block_ip" and payload["args"]["ip"] == ATTACKER


# ---- endpoint actions: ending malware, quarantine, persistence, isolation ------

MALWARE_SHA = "a" * 64
C2 = "185.220.101.4"


def alert_from(world, data, event_type="network_connection", rule="malware:known_hash", **event_fields):
    """An alert raised from an agent record, the way the pipeline stores it."""

    event = Event(
        tenant_id=world.tenant, timestamp=now(), source="agent", event_type=event_type, severity=5,
        data_source_id=world.source.id, raw_data={"type": event_type, "data": data}, **event_fields,
    )
    world.db.add(event)
    world.db.flush()
    alert = Alert(
        tenant_id=world.tenant, event_id=event.id, alert_type="detection", source="agent",
        rule_name=rule, title="x", description="x", severity=5, status="OPEN", detected_at=now(),
    )
    world.db.add(alert)
    world.db.commit()
    world.alert = alert.id
    return alert


def test_kill_names_the_program_by_fingerprint_and_ends_its_copies(world):
    alert_from(world, {"pid": 4242, "exe": r"C:\Users\Public\svc.exe", "sha256": MALWARE_SHA.upper(),
                       "remote_ip": C2}, destination_ip=C2, process_id="4242")

    response = world.request("agent_kill_process")
    assert response.parameters["pid"] == 4242
    assert response.parameters["sha256"] == MALWARE_SHA
    assert response.parameters["all_instances"] is True

    world.approve_and_run(response)
    payload = world.poll()[0]["payload"]
    assert payload["action"] == "kill_process"
    assert payload["args"] == {"pid": 4242, "sha256": MALWARE_SHA, "path": r"C:\Users\Public\svc.exe", "all_instances": True}


def test_kill_without_a_way_to_name_the_program_is_refused(world):
    alert_from(world, {"pid": 4242})
    with pytest.raises(HTTPException) as error:
        world.request("agent_kill_process")
    assert "cannot prove" in error.value.detail

    alert_from(world, {"exe": "/tmp/x"})
    with pytest.raises(HTTPException):
        world.request("agent_kill_process")


def test_kill_reads_sysmon_process_events(world):
    alert_from(world, {}, event_type="process_creation", rule="credential_dumping_tool", process_id="77")
    event = world.db.get(Event, world.db.get(Alert, world.alert).event_id)
    event.raw_data = {"winlog": {"event_data": {
        "ProcessId": "77", "Image": r"C:\Temp\m.exe", "Hashes": f"MD5=00,SHA256={MALWARE_SHA.upper()}",
    }}}
    world.db.commit()

    response = world.request("agent_kill_process")
    assert response.parameters["pid"] == 77 and response.parameters["sha256"] == MALWARE_SHA


def test_quarantine_needs_the_file_and_its_fingerprint(world):
    alert_from(world, {"category": "registry_autorun", "path": r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run\x",
                       "target": r"C:\Users\Public\x.exe", "sha256": MALWARE_SHA, "platform": "windows"},
               event_type="persistence_change", rule="persistence:autorun_from_abused_folder")

    response = world.request("agent_quarantine_file")
    # For an autorun the file to move is the program it starts.
    assert response.parameters["path"] == r"C:\Users\Public\x.exe" and response.parameters["sha256"] == MALWARE_SHA

    alert_from(world, {"exe": "/tmp/x"})
    with pytest.raises(HTTPException) as error:
        world.request("agent_quarantine_file")
    assert "fingerprint" in error.value.detail


def test_quarantine_and_removal_can_be_undone_with_the_helper_s_backup(world):
    alert_from(world, {"category": "registry_autorun", "path": r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run\x",
                       "target": r"C:\Users\Public\x.exe", "sha256": MALWARE_SHA, "platform": "windows"},
               event_type="persistence_change", rule="persistence:autorun_from_abused_folder")
    windows_heartbeat(world)

    for action, reverse, argument in (
        ("agent_quarantine_file", "restore_file", "quarantine_id"),
        ("agent_remove_persistence", "restore_persistence", "backup_id"),
    ):
        response = world.approve_and_run(world.request(action))
        original = world.poll()[0]
        world.report(original["id"])

        world.db.expire_all()
        agent_commands.undo_response(world.db, world.db.get(ResponseAction, response.id), world.approver)
        undo = world.poll()[0]
        assert undo["payload"]["action"] == reverse
        assert undo["payload"]["args"] == {argument: original["id"]}
        world.report(undo["id"])


def test_an_ended_program_cannot_be_undone(world):
    alert_from(world, {"pid": 4242, "sha256": MALWARE_SHA})
    response = world.approve_and_run(world.request("agent_kill_process"))
    world.report(world.poll()[0]["id"])

    world.db.expire_all()
    with pytest.raises(HTTPException) as error:
        agent_commands.undo_response(world.db, world.db.get(ResponseAction, response.id), None)
    assert "cannot be restarted" in error.value.detail


def test_windows_persistence_removal_sends_the_sensor_s_own_description(world):
    windows_heartbeat(world)
    alert_from(world, {"category": "scheduled_task", "path": r"\Updater", "change": "added", "platform": "windows"},
               event_type="persistence_change", rule="persistence:new_autorun")

    world.approve_and_run(world.request("agent_remove_persistence"))
    payload = world.poll()[0]["payload"]
    assert payload["action"] == "remove_persistence"
    assert payload["args"] == {"category": "scheduled_task", "path": r"\Updater"}


def test_removed_or_unremovable_persistence_is_refused(world):
    windows_heartbeat(world)
    alert_from(world, {"category": "scheduled_task", "path": r"\Updater", "change": "removed", "platform": "windows"},
               event_type="persistence_change")
    with pytest.raises(HTTPException):
        world.request("agent_remove_persistence")

    alert_from(world, {"category": "hosts", "path": r"C:\Windows\System32\drivers\etc\hosts", "platform": "windows"},
               event_type="file_integrity_change")
    with pytest.raises(HTTPException):
        world.request("agent_remove_persistence")


def test_linux_moves_only_files_that_belong_wholly_to_the_attacker(world):
    alert_from(world, {"category": "cron", "path": "/etc/cron.d/miner", "change": "added"},
               event_type="persistence_change", rule="persistence:suspicious_job")
    assert world.request("agent_remove_persistence").parameters["category"] == "file"

    alert_from(world, {"category": "cron", "path": "/etc/crontab", "change": "modified"},
               event_type="persistence_change", rule="persistence:suspicious_job")
    with pytest.raises(HTTPException) as error:
        world.request("agent_remove_persistence")
    assert "by hand" in error.value.detail


def test_isolation_always_needs_a_person(world):
    from app.services.playbooks import validate_steps

    response = world.request("agent_isolate_host")
    assert response.status == "PENDING_APPROVAL"
    assert response.parameters["duration_seconds"] == agent_commands.DEFAULT_ISOLATE_SECONDS

    with pytest.raises(ValueError):
        validate_steps([{"action": "agent_isolate_host", "auto_execute": True}])

    world.approve_and_run(response)
    payload = world.poll()[0]["payload"]
    assert payload["action"] == "isolate_host" and payload["args"] == {"duration_seconds": 4 * 3600}


def test_isolation_can_be_released_from_seer(world):
    response = world.approve_and_run(world.request("agent_isolate_host"))
    world.report(world.poll()[0]["id"])

    world.db.expire_all()
    agent_commands.undo_response(world.db, world.db.get(ResponseAction, response.id), None)
    release = world.poll()[0]["payload"]
    assert release["action"] == "release_host" and release["args"] == {}


def test_block_on_an_outbound_alert_blocks_the_address_called(world):
    """Regression: the block read only the source address, so a reverse
    shell or malware calling home could not be blocked at all."""

    alert_from(world, {"pid": 1, "remote_ip": C2}, rule="endpoint:reverse_shell",
               source_ip="10.0.0.5", destination_ip=C2)
    assert world.request("agent_block_ip").parameters["ip"] == C2


def test_new_commands_carry_only_their_own_arguments(world):
    with pytest.raises(HTTPException):
        agent_commands.validate_args("kill_process", {"pid": 1, "command": "rm -rf /"})
    with pytest.raises(HTTPException):
        agent_commands.validate_args("release_host", {"ip": "1.2.3.4"})
