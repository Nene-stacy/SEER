"""
SEER's built-in playbook library: on by default, mapped to MITRE ATT&CK
and OWASP, matched by rule pattern and technique, editable and restorable.
"""

from datetime import datetime, timezone

import pytest

from app.models.alert import Alert
from app.models.event import Event
from app.models.organization import Organization
from app.models.playbook import Playbook, PlaybookRun
from app.services import playbook_library as library
from app.services import playbooks as pb
from app.services.soar.action_registry import ACTION_DEFINITIONS
from tests.test_playbooks import env, make_playbook  # noqa: F401


def install(session, tenant_id=1):
    organization = session.get(Organization, tenant_id)
    return library.install_for(session, organization)


def alert(session, rule, severity=5, techniques=None, dedup=None, tenant_id=1, **event_fields):
    event = Event(
        tenant_id=tenant_id, timestamp=datetime.now(timezone.utc), source="agent",
        event_type=event_fields.pop("event_type", "network_connection"), severity=severity,
        mitre_techniques=techniques, **event_fields,
    )
    session.add(event)
    session.flush()
    item = Alert(
        tenant_id=tenant_id, event_id=event.id, alert_type="SENTINEL", source="agent",
        rule_name=rule, title=rule, description="x", severity=severity, status="OPEN",
        detected_at=datetime.now(timezone.utc), deduplication_key=dedup,
    )
    session.add(item)
    session.commit()
    return item


def chosen(session, item):
    return [playbook.library_key or playbook.name for playbook in pb.matching_playbooks(session, item)]


# ---- the content -----------------------------------------------------------

def test_every_template_is_valid_and_documented():
    keys = set()
    for template in library.TEMPLATES:
        assert template.key not in keys
        keys.add(template.key)

        # Steps pass the same checks as an administrator's playbook, so no
        # library playbook can run unattended what must wait for a person.
        pb.validate_steps(template.steps)

        assert template.description and len(template.name) <= 120
        if not template.catch_all:
            assert template.match_rules or template.match_techniques
            assert template.mitre, f"{template.key} has no ATT&CK mapping"
            for technique, name in template.mitre:
                assert technique.startswith("T") and name


def test_isolation_and_account_locks_always_wait_for_a_person():
    for template in library.TEMPLATES:
        for step in template.steps:
            if step["action"] in ("agent_isolate_host", "agent_lock_account", "agent_remove_persistence"):
                assert not step["auto_execute"], f"{template.key}: {step['action']} runs unattended"


def test_web_playbooks_cite_the_owasp_top_10_2025():
    web = library.BY_KEY["web-attack"].frameworks()["owasp"]
    assert {"id": "A05:2025", "name": "Injection"} in web
    assert all(item["id"].endswith(":2025") for template in library.TEMPLATES for item in template.frameworks()["owasp"])


def test_every_action_the_library_uses_exists():
    for template in library.TEMPLATES:
        for step in template.steps:
            assert step["action"] in ACTION_DEFINITIONS


# ---- installing ------------------------------------------------------------

def test_every_organization_gets_the_library_switched_on_once(env):
    _, _, Session = env
    session = Session()

    added = library.install_everywhere(session)
    assert added == 2 * len(library.TEMPLATES)  # two organizations in the fixture

    mine = session.query(Playbook).filter(Playbook.tenant_id == 1).all()
    assert len(mine) == len(library.TEMPLATES)
    assert all(item.enabled for item in mine)
    assert session.get(Organization, 1).playbook_library_version == library.LIBRARY_VERSION

    # Running again adds nothing, and a deleted playbook stays deleted.
    session.delete(mine[0])
    session.commit()
    assert library.install_everywhere(session) == 0
    assert session.query(Playbook).filter(Playbook.tenant_id == 1).count() == len(library.TEMPLATES) - 1


def test_an_organization_s_own_playbook_name_is_never_overwritten(env):
    _, _, Session = env
    session = Session()
    make_playbook(session, name=library.TEMPLATES[0].name)

    install(session)

    names = [item.name for item in session.query(Playbook).filter(Playbook.tenant_id == 1)]
    assert library.TEMPLATES[0].name in names and library.TEMPLATES[0].name + " (2)" in names


# ---- matching --------------------------------------------------------------

def test_each_attack_goes_to_its_own_playbook(env):
    _, _, Session = env
    session = Session()
    install(session)

    cases = {
        "malware:known_hash": "known-malware",
        "endpoint:reverse_shell": "remote-shell",
        "lsass_dump": "credential-theft",
        "shadow_copy_deletion": "ransomware",
        "persistence:autorun_from_abused_folder": "persistence",
        "persistence:new_root_account": "new-privileged-account",
        "web:sql_injection": "web-attack",
        "integrity:web_shell": "web-shell",
        "mitm:arp_spoofing": "man-in-the-middle",
        "ips:sql_injection_attempt": "network-intrusion",
    }
    for rule, key in cases.items():
        assert chosen(session, alert(session, rule)) == [key], rule


def test_a_new_detection_is_covered_by_its_attack_technique(env):
    _, _, Session = env
    session = Session()
    install(session)

    # No playbook names this rule, but it is credential dumping (T1003.006).
    item = alert(session, "dcsync_detected", techniques=["T1003.006"])
    assert chosen(session, item) == ["credential-theft"]


def test_an_administrator_s_rule_name_still_finds_the_library_playbook(env):
    _, _, Session = env
    session = Session()
    install(session)

    item = alert(session, "SSH guessing on web servers", severity=4,
                 dedup="repeated_failed_logins:rule-3:45.33.32.156", event_type="authentication_failure")
    assert chosen(session, item) == ["brute-force"]


def test_only_one_playbook_answers_an_alert(env):
    _, _, Session = env
    session = Session()
    install(session)

    # Rule says reverse shell, techniques also say T1105 (unusual-outbound):
    # the exact rule wins and only one playbook runs.
    item = alert(session, "endpoint:reverse_shell", techniques=["T1059.004", "T1105"])
    assert chosen(session, item) == ["remote-shell"]


def test_a_playbook_written_for_the_rule_wins_over_the_library(env):
    _, _, Session = env
    session = Session()
    install(session)
    make_playbook(session, name="Our own malware response", rule="malware:known_hash", severity=4)

    assert chosen(session, alert(session, "malware:known_hash")) == ["Our own malware response"]


def test_the_catch_all_answers_only_what_nothing_else_does(env):
    _, _, Session = env
    session = Session()
    install(session)

    assert chosen(session, alert(session, "something_new_and_critical")) == ["any-critical"]
    assert chosen(session, alert(session, "something_new_but_minor", severity=3)) == []
    assert "any-critical" not in chosen(session, alert(session, "malware:known_hash"))


def test_switched_off_library_playbooks_do_nothing(env):
    _, _, Session = env
    session = Session()
    install(session)
    session.query(Playbook).update({Playbook.enabled: False})
    session.commit()

    assert chosen(session, alert(session, "malware:known_hash")) == []


def test_the_library_contains_malware_end_to_end_without_anyone(env):
    """Known malware calling out: kill, quarantine and block run by themselves."""

    from app.models.response_action import ResponseAction

    _, _, Session = env
    session = Session()
    install(session)

    item = alert(session, "malware:known_hash", destination_ip="185.220.101.4")
    runs = pb.start_playbooks_for_alert(session, item)
    run = session.get(PlaybookRun, runs[0].id)

    # No agent sent this alert, so the agent steps cannot be requested; the
    # run carries on and still opens the incident.
    actions = [entry["action"] for entry in run.step_results]
    assert actions[:4] == ["agent_kill_process", "agent_quarantine_file", "agent_block_ip", "create_incident"]
    incident = session.query(ResponseAction).filter(ResponseAction.action_name == "create_incident").one()
    assert incident.status == "SUCCEEDED"


# ---- the API ---------------------------------------------------------------

def test_the_library_can_be_listed_restored_and_added_back(env):
    client, login, Session = env
    session = Session()
    install(session)
    admin = login("org_admin@a.test")

    listing = client.get("/api/v1/playbooks/library", headers=admin).json()
    assert len(listing) == len(library.TEMPLATES)
    ransomware = next(item for item in listing if item["key"] == "ransomware")
    assert ransomware["installed"] and ransomware["enabled"] and not ransomware["changed"]
    assert {"id": "T1486", "name": "Data Encrypted for Impact"} in ransomware["frameworks"]["mitre"]

    # An administrator edits it...
    changed = client.put(f"/api/v1/playbooks/{ransomware['playbook_id']}", headers=admin,
                         json={"minimum_severity": 4, "match_techniques": ["T1486"]}).json()
    assert changed["minimum_severity"] == 4 and changed["built_in"]
    assert next(i for i in client.get("/api/v1/playbooks/library", headers=admin).json()
                if i["key"] == "ransomware")["changed"]

    # ...and puts SEER's version back.
    restored = client.post(f"/api/v1/playbooks/{ransomware['playbook_id']}/restore-default", headers=admin).json()
    assert restored["minimum_severity"] == 5 and "T1490" in restored["match_techniques"]

    # Deleted, then added back.
    assert client.delete(f"/api/v1/playbooks/{ransomware['playbook_id']}", headers=admin).status_code == 204
    back = client.post("/api/v1/playbooks/library/ransomware", headers=admin)
    assert back.status_code == 201 and back.json()["library_key"] == "ransomware"

    assert client.post("/api/v1/playbooks/library/no-such-thing", headers=admin).status_code == 404


def test_analysts_can_read_but_not_change_the_library(env):
    client, login, Session = env
    session = Session()
    install(session)
    analyst = login("analyst@a.test")

    assert client.get("/api/v1/playbooks/library", headers=analyst).status_code == 200
    assert client.post("/api/v1/playbooks/library/ransomware", headers=analyst).status_code == 403


def test_an_administrator_can_write_a_pattern_playbook(env):
    client, login, _ = env
    admin = login("org_admin@a.test")

    created = client.post("/api/v1/playbooks", headers=admin, json={
        "name": "All persistence, our way", "match_rules": ["persistence:*"],
        "steps": [{"action": "create_incident"}], "enabled": True,
    })
    assert created.status_code == 201
    body = created.json()
    assert body["match_rules"] == ["persistence:*"] and body["rule_name"] == "" and not body["built_in"]

    too_many = client.post("/api/v1/playbooks", headers=admin, json={
        "name": "x", "match_rules": [f"r{i}" for i in range(60)], "steps": [{"action": "create_incident"}],
    })
    assert too_many.status_code == 422


def test_restoring_an_administrator_s_own_playbook_is_refused(env):
    client, login, Session = env
    session = Session()
    playbook = make_playbook(session)
    admin = login("org_admin@a.test")

    assert client.post(f"/api/v1/playbooks/{playbook.id}/restore-default", headers=admin).status_code == 409


def test_editing_a_playbook_keeps_its_rule_meaningful(env):
    # The edit form sends an empty rule when the playbook answers patterns,
    # and "*" or empty means "any rule" once the patterns are cleared.
    client, login, _ = env
    admin = login("org_admin@a.test")
    playbook = client.post("/api/v1/playbooks", headers=admin, json={
        "name": "Ours", "match_rules": ["persistence:*"],
        "steps": [{"action": "create_incident"}],
    }).json()

    renamed = client.put(f"/api/v1/playbooks/{playbook['id']}", headers=admin, json={
        "name": "Ours, renamed", "rule_name": "", "match_rules": ["persistence:*"],
    }).json()
    assert renamed["name"] == "Ours, renamed" and renamed["rule_name"] == ""

    cleared = client.put(f"/api/v1/playbooks/{playbook['id']}", headers=admin, json={
        "rule_name": "", "match_rules": [], "match_techniques": [],
    }).json()
    assert cleared["rule_name"] == "*"


def test_an_edited_built_in_playbook_is_marked_and_can_be_restored(env):
    client, login, Session = env
    session = Session()
    install(session)
    session.close()
    admin = login("org_admin@a.test")
    built_in = next(p for p in client.get("/api/v1/playbooks", headers=admin).json() if p["built_in"])
    steps = list(reversed(built_in["steps"]))

    response = client.put(f"/api/v1/playbooks/{built_in['id']}", headers=admin, json={
        "name": built_in["name"] + " (ours)", "steps": steps, "verify_minutes": 15,
    })
    assert response.status_code == 200
    assert [s["action"] for s in response.json()["steps"]] == [s["action"] for s in steps]

    library = {entry["key"]: entry for entry in client.get("/api/v1/playbooks/library", headers=admin).json()}
    assert library[built_in["library_key"]]["changed"] is True

    restored = client.post(f"/api/v1/playbooks/{built_in['id']}/restore-default", headers=admin).json()
    assert restored["name"] == built_in["name"]
