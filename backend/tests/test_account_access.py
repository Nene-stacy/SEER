"""Joining SEER and recovering an account: the rules that make it safe."""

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
from app.models.account_token import AccountToken
from app.models.organization import Organization
from app.models.user import User
from app.services import account_access

PASSWORD = "Correct-Horse-Battery-9"
NEW_PASSWORD = "Another-Long-Passphrase-42"


@pytest.fixture
def mail(monkeypatch):
    """Capture the invitation and reset emails instead of sending them."""

    outbox = []
    monkeypatch.setattr(
        account_access, "send_email",
        lambda to, subject, body: outbox.append((to, subject, body)) or None,
    )

    return outbox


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

    def login(email, password=PASSWORD):
        return client.post(
            "/api/v1/auth/login",
            data={"username": email, "password": password},
        )

    def headers(email):
        return {"Authorization": f"Bearer {login(email).json()['access_token']}"}

    yield client, headers, login, Session
    app.dependency_overrides.clear()


def token_from(body: str) -> str:
    return body.split("token=")[1].split("\n")[0].strip()


# ---- inviting -------------------------------------------------------------

def test_an_admin_invites_someone_who_then_sets_their_own_password(env, mail):
    client, headers, login, Session = env

    invited = client.post(
        "/api/v1/users/invite",
        headers=headers("org_admin@a.test"),
        json={"email": "new@a.test", "role": "ANALYST"},
    )
    assert invited.status_code == 201, invited.text
    assert invited.json()["email_sent"] is True

    to, subject, body = mail[0]
    assert to == "new@a.test"
    assert "SEER account" in subject

    # The account cannot be used until a password is set.
    assert login("new@a.test").status_code == 401

    accepted = client.post(
        "/api/v1/auth/accept-invite",
        json={"token": token_from(body), "password": NEW_PASSWORD},
    )
    assert accepted.status_code == 200, accepted.text

    assert login("new@a.test", NEW_PASSWORD).status_code == 200


def test_an_analyst_cannot_invite_anyone(env, mail):
    client, headers, _, _ = env

    response = client.post(
        "/api/v1/users/invite",
        headers=headers("analyst@a.test"),
        json={"email": "new@a.test"},
    )
    assert response.status_code == 403


def test_inviting_an_active_account_is_refused(env, mail):
    """Otherwise an invite would be a way to take over somebody's account."""

    client, headers, _, _ = env

    response = client.post(
        "/api/v1/users/invite",
        headers=headers("org_admin@a.test"),
        json={"email": "analyst@a.test"},
    )
    assert response.status_code == 409
    assert "reset their own password" in response.text


def test_someone_who_never_accepted_can_be_invited_again(env, mail):
    client, headers, _, _ = env
    body = {"email": "new@a.test", "role": "ANALYST"}

    client.post("/api/v1/users/invite", headers=headers("org_admin@a.test"), json=body)
    again = client.post(
        "/api/v1/users/invite", headers=headers("org_admin@a.test"), json=body
    )

    assert again.status_code == 201
    assert len(mail) == 2


def test_the_older_invitation_stops_working(env, mail):
    """Only the newest link is live, so a forwarded old email is useless."""

    client, headers, _, _ = env
    body = {"email": "new@a.test", "role": "ANALYST"}

    client.post("/api/v1/users/invite", headers=headers("org_admin@a.test"), json=body)
    client.post("/api/v1/users/invite", headers=headers("org_admin@a.test"), json=body)

    first = client.post(
        "/api/v1/auth/accept-invite",
        json={"token": token_from(mail[0][2]), "password": NEW_PASSWORD},
    )
    assert first.status_code == 400

    second = client.post(
        "/api/v1/auth/accept-invite",
        json={"token": token_from(mail[1][2]), "password": NEW_PASSWORD},
    )
    assert second.status_code == 200


def test_an_invitation_cannot_be_used_twice(env, mail):
    client, headers, _, _ = env

    client.post(
        "/api/v1/users/invite",
        headers=headers("org_admin@a.test"),
        json={"email": "new@a.test"},
    )
    token = token_from(mail[0][2])

    assert client.post(
        "/api/v1/auth/accept-invite",
        json={"token": token, "password": NEW_PASSWORD},
    ).status_code == 200

    assert client.post(
        "/api/v1/auth/accept-invite",
        json={"token": token, "password": "Yet-Another-Passphrase-7"},
    ).status_code == 400


def test_an_email_address_from_another_organization_is_refused(env, mail):
    client, headers, _, Session = env
    session = Session()
    session.add(
        User(
            organization_id=2, email="pending@b.test",
            password_hash=hash_password(PASSWORD), role="ANALYST", is_active=False,
        )
    )
    session.commit()

    response = client.post(
        "/api/v1/users/invite",
        headers=headers("org_admin@a.test"),
        json={"email": "pending@b.test"},
    )
    assert response.status_code == 409
    assert "another organization" in response.text


# ---- resetting ------------------------------------------------------------

def test_someone_can_reset_their_forgotten_password(env, mail):
    client, headers, login, _ = env

    assert client.post(
        "/api/v1/auth/forgot-password", json={"email": "analyst@a.test"}
    ).status_code == 204

    token = token_from(mail[0][2])

    reset = client.post(
        "/api/v1/auth/reset-password",
        json={"token": token, "password": NEW_PASSWORD},
    )
    assert reset.status_code == 200

    assert login("analyst@a.test", NEW_PASSWORD).status_code == 200
    assert login("analyst@a.test", PASSWORD).status_code == 401


def test_asking_about_an_unknown_address_looks_identical(env, mail):
    """
    Otherwise the form becomes a way to discover who uses SEER.
    """

    client, _, _, _ = env

    known = client.post(
        "/api/v1/auth/forgot-password", json={"email": "analyst@a.test"}
    )
    unknown = client.post(
        "/api/v1/auth/forgot-password", json={"email": "nobody@nowhere.test"}
    )

    assert known.status_code == unknown.status_code == 204
    assert known.content == unknown.content
    assert len(mail) == 1, "only the real address receives anything"


def test_a_reset_link_expires(env, mail):
    client, _, _, Session = env
    session = Session()

    client.post("/api/v1/auth/forgot-password", json={"email": "analyst@a.test"})

    record = session.query(AccountToken).one()
    record.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    session.commit()

    response = client.post(
        "/api/v1/auth/reset-password",
        json={"token": token_from(mail[0][2]), "password": NEW_PASSWORD},
    )
    assert response.status_code == 400


def test_an_invite_link_cannot_be_used_to_reset(env, mail):
    """The purposes are separate, so a long-lived invite cannot stand in
    for a short-lived reset."""

    client, headers, _, _ = env

    client.post(
        "/api/v1/users/invite",
        headers=headers("org_admin@a.test"),
        json={"email": "new@a.test"},
    )

    response = client.post(
        "/api/v1/auth/reset-password",
        json={"token": token_from(mail[0][2]), "password": NEW_PASSWORD},
    )
    assert response.status_code == 400


def test_a_made_up_token_is_refused(env, mail):
    client, _, _, _ = env

    response = client.post(
        "/api/v1/auth/reset-password",
        json={"token": "x" * 40, "password": NEW_PASSWORD},
    )
    assert response.status_code == 400


def test_repeated_requests_are_throttled(env, mail, monkeypatch):
    monkeypatch.setattr(account_access, "MAX_REQUESTS_PER_HOUR", 2)

    client, _, _, _ = env

    for _ in range(5):
        client.post("/api/v1/auth/forgot-password", json={"email": "analyst@a.test"})

    assert len(mail) == 2, "the form must not be usable to flood an inbox"


def test_a_short_password_is_refused(env, mail):
    client, headers, _, _ = env

    client.post(
        "/api/v1/users/invite",
        headers=headers("org_admin@a.test"),
        json={"email": "new@a.test"},
    )

    response = client.post(
        "/api/v1/auth/accept-invite",
        json={"token": token_from(mail[0][2]), "password": "short"},
    )
    assert response.status_code == 422


# ---- the token itself -----------------------------------------------------

def test_only_a_hash_of_the_link_is_stored(env, mail):
    """A copy of the database must not let anyone take over an account."""

    client, headers, _, Session = env
    session = Session()

    client.post(
        "/api/v1/users/invite",
        headers=headers("org_admin@a.test"),
        json={"email": "new@a.test"},
    )

    token = token_from(mail[0][2])
    record = session.query(AccountToken).one()

    assert token not in record.token_hash
    assert record.token_hash != token
    assert len(record.token_hash) == 64


# ---- sessions end when the password changes ------------------------------

def test_resetting_a_password_signs_out_existing_sessions(env, mail):
    """
    A reset after a break-in has to remove the intruder, not just change
    what the owner types.
    """

    client, headers, _, _ = env
    old_session = headers("analyst@a.test")

    # The old token works right now.
    assert client.get("/api/v1/auth/me", headers=old_session).status_code == 200

    client.post("/api/v1/auth/forgot-password", json={"email": "analyst@a.test"})
    client.post(
        "/api/v1/auth/reset-password",
        json={"token": token_from(mail[0][2]), "password": NEW_PASSWORD},
    )

    assert client.get("/api/v1/auth/me", headers=old_session).status_code == 401


def test_deactivating_someone_ends_their_session_immediately(env):
    client, headers, _, Session = env
    session = Session()

    target = session.query(User).filter(User.email == "analyst@a.test").one()
    their_session = headers("analyst@a.test")

    assert client.get("/api/v1/auth/me", headers=their_session).status_code == 200

    client.patch(
        f"/api/v1/users/{target.id}/deactivate",
        headers=headers("org_admin@a.test"),
    )

    assert client.get("/api/v1/auth/me", headers=their_session).status_code == 401


def test_an_unaffected_user_stays_signed_in(env, mail):
    client, headers, _, _ = env
    admin_session = headers("org_admin@a.test")

    client.post("/api/v1/auth/forgot-password", json={"email": "analyst@a.test"})
    client.post(
        "/api/v1/auth/reset-password",
        json={"token": token_from(mail[0][2]), "password": NEW_PASSWORD},
    )

    assert client.get("/api/v1/auth/me", headers=admin_session).status_code == 200


def test_a_failed_email_hands_the_link_to_the_admin(env, monkeypatch):
    """
    Without this, a SEER with no mail server could create accounts that
    nobody could ever activate.
    """

    monkeypatch.setattr(
        account_access, "send_email",
        lambda to, subject, body: "Email is not configured on this SEER server.",
    )

    client, headers, login, _ = env

    response = client.post(
        "/api/v1/users/invite",
        headers=headers("org_admin@a.test"),
        json={"email": "new@a.test"},
    )

    assert response.status_code == 201
    body = response.json()
    assert body["email_sent"] is False
    assert "token=" in body["invite_link"]

    # And the link actually works.
    accepted = client.post(
        "/api/v1/auth/accept-invite",
        json={"token": body["invite_link"].split("token=")[1], "password": NEW_PASSWORD},
    )
    assert accepted.status_code == 200
    assert login("new@a.test", NEW_PASSWORD).status_code == 200


def test_a_successful_email_does_not_expose_the_link(env, mail):
    """The link belongs in the recipient's inbox, not in an API response."""

    client, headers, _, _ = env

    response = client.post(
        "/api/v1/users/invite",
        headers=headers("org_admin@a.test"),
        json={"email": "new@a.test"},
    )

    assert response.json()["email_sent"] is True
    assert "invite_link" not in response.json()


# ---- a reset link an administrator asks for ---------------------------------


def test_without_email_an_admin_gets_a_reset_link_to_pass_on(env, monkeypatch):
    client, headers, login, Session = env
    monkeypatch.setattr(account_access, "send_email", lambda *args: "Email is not configured.")
    session = Session()
    analyst = session.query(User).filter(User.email == "analyst@a.test").one()
    analyst_id = analyst.id
    session.close()

    response = client.post(f"/api/v1/users/{analyst_id}/reset-link", headers=headers("org_admin@a.test"))

    assert response.status_code == 200
    body = response.json()
    assert body["email_sent"] is False and "/app/reset-password?token=" in body["reset_link"]

    # The link works, and the old password stops working.
    used = client.post("/api/v1/auth/reset-password", json={
        "token": body["reset_link"].split("token=")[1], "password": NEW_PASSWORD,
    })
    assert used.status_code == 200
    assert login("analyst@a.test").status_code == 401
    assert login("analyst@a.test", NEW_PASSWORD).status_code == 200


def test_with_email_the_reset_link_goes_to_the_person_not_the_admin(env, mail):
    client, headers, _, Session = env
    session = Session()
    analyst_id = session.query(User).filter(User.email == "analyst@a.test").one().id
    session.close()

    body = client.post(f"/api/v1/users/{analyst_id}/reset-link", headers=headers("org_admin@a.test")).json()

    assert body["email_sent"] is True and "reset_link" not in body
    assert mail[-1][0] == "analyst@a.test"


def test_only_an_admin_of_the_same_organization_can_ask(env, mail):
    client, headers, _, Session = env
    session = Session()
    theirs = session.query(User).filter(User.email == "analyst@b.test").one().id
    ours = session.query(User).filter(User.email == "analyst@a.test").one().id
    session.close()

    assert client.post(f"/api/v1/users/{theirs}/reset-link", headers=headers("org_admin@a.test")).status_code == 404
    assert client.post(f"/api/v1/users/{ours}/reset-link", headers=headers("analyst@a.test")).status_code == 403


# ---- removing someone -------------------------------------------------------


def user_id(Session, email):
    session = Session()
    try:
        return session.query(User).filter(User.email == email).one().id
    finally:
        session.close()


def test_an_invitation_never_accepted_is_deleted_outright(env, mail):
    client, headers, _, Session = env
    admin = headers("org_admin@a.test")
    client.post("/api/v1/users/invite", headers=admin, json={"email": "new@a.test", "role": "VIEWER"})
    new_id = user_id(Session, "new@a.test")

    body = client.delete(f"/api/v1/users/{new_id}", headers=admin).json()

    assert body["outcome"] == "deleted"
    session = Session()
    assert session.get(User, new_id) is None
    assert session.query(AccountToken).filter(AccountToken.user_id == new_id).count() == 0
    session.close()


def test_someone_with_history_is_removed_but_their_history_stays(env, mail):
    from app.models.audit_log import AuditLog

    client, headers, login, Session = env
    analyst_token = headers("analyst@a.test")  # signing in leaves history
    analyst_id = user_id(Session, "analyst@a.test")
    admin = headers("org_admin@a.test")

    body = client.delete(f"/api/v1/users/{analyst_id}", headers=admin).json()
    assert body["outcome"] == "removed"

    session = Session()
    row = session.get(User, analyst_id)
    assert row is not None and row.removed_at is not None and not row.is_active
    assert row.email.endswith("@removed.invalid")
    assert session.query(AuditLog).filter(AuditLog.actor_user_id == analyst_id).count() > 0
    removal = session.query(AuditLog).filter(AuditLog.action == "USER_REMOVED").one()
    assert removal.details["email"] == "analyst@a.test"
    session.close()

    # Gone from the list, cannot sign in, and their open session ends.
    emails = [u["email"] for u in client.get("/api/v1/users/", headers=admin).json()]
    assert "analyst@a.test" not in emails and not any("removed.invalid" in e for e in emails)
    assert login("analyst@a.test").status_code == 401
    assert client.get("/api/v1/auth/me", headers=analyst_token).status_code in (401, 403)


def test_a_removed_address_can_be_invited_again(env, mail):
    client, headers, _, Session = env
    admin = headers("org_admin@a.test")
    headers("analyst@a.test")
    client.delete(f"/api/v1/users/{user_id(Session, 'analyst@a.test')}", headers=admin)

    again = client.post("/api/v1/users/invite", headers=admin, json={"email": "analyst@a.test", "role": "ANALYST"})

    assert again.status_code == 201


def test_a_removed_person_cannot_be_brought_back_or_changed(env, mail):
    client, headers, _, Session = env
    admin = headers("org_admin@a.test")
    headers("analyst@a.test")
    analyst_id = user_id(Session, "analyst@a.test")
    client.delete(f"/api/v1/users/{analyst_id}", headers=admin)

    assert client.patch(f"/api/v1/users/{analyst_id}/reactivate", headers=admin).status_code == 404
    assert client.post(f"/api/v1/users/{analyst_id}/reset-link", headers=admin).status_code == 404
    assert client.delete(f"/api/v1/users/{analyst_id}", headers=admin).status_code == 404


def test_nobody_removes_themselves(env, mail):
    # Whoever removes an administrator is an active administrator, so the
    # organization always keeps one. Removing yourself is the one way to
    # leave it with none, and it is refused.
    client, headers, _, Session = env
    admin = headers("org_admin@a.test")
    admin_id = user_id(Session, "org_admin@a.test")

    assert client.delete(f"/api/v1/users/{admin_id}", headers=admin).status_code == 400


def test_one_administrator_can_remove_another(env, mail):
    client, headers, _, Session = env
    admin = headers("org_admin@a.test")
    admin_id = user_id(Session, "org_admin@a.test")
    analyst_id = user_id(Session, "analyst@a.test")
    client.patch(f"/api/v1/users/{analyst_id}/role", headers=admin, json={"role": "ORG_ADMIN"})

    assert client.delete(f"/api/v1/users/{admin_id}", headers=headers("analyst@a.test")).status_code == 200


def test_only_admins_of_the_same_organization_remove_people(env, mail):
    client, headers, _, Session = env
    theirs = user_id(Session, "analyst@b.test")
    ours = user_id(Session, "org_admin@a.test")

    assert client.delete(f"/api/v1/users/{theirs}", headers=headers("org_admin@a.test")).status_code == 404
    assert client.delete(f"/api/v1/users/{ours}", headers=headers("analyst@a.test")).status_code == 403
