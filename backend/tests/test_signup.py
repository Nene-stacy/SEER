"""Creating an account: who may, what it creates, and what it refuses."""

from datetime import datetime, timedelta, timezone

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.database import Base
from app.core.security import hash_password
from app.core.tenant import get_db
from app.main import DashboardFiles, app
from app.models.audit_log import AuditLog
from app.models.organization import Organization
from app.models.playbook import Playbook
from app.models.user import User
from app.services import account_access, playbook_library

PASSWORD = "Correct-Horse-Battery-9"


@pytest.fixture
def env(monkeypatch):
    monkeypatch.delenv("SEER_ALLOW_SIGNUP", raising=False)
    monkeypatch.delenv("SEER_SIGNUP_HOURLY_LIMIT", raising=False)

    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine, autoflush=False, autocommit=False)

    def override_db():
        session = Session()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override_db
    yield TestClient(app), Session
    app.dependency_overrides.clear()


def signup(client, name="Acme Ltd", email="owner@acme.test", password=PASSWORD):
    return client.post(
        "/api/v1/auth/signup",
        json={"organization_name": name, "email": email, "password": password},
    )


def existing_org(Session, name="Existing Co", email="admin@existing.test"):
    db = Session()
    org = Organization(name=name, slug=name.lower().replace(" ", "-"))
    db.add(org)
    db.flush()
    db.add(User(
        organization_id=org.id, email=email,
        password_hash=hash_password(PASSWORD), role="ORG_ADMIN", is_active=True,
    ))
    db.commit()
    db.close()


# ---- who may sign up ------------------------------------------------------

def test_a_new_install_takes_its_first_account(env):
    client, _ = env

    status = client.get("/api/v1/auth/signup").json()
    assert status == {"open": True, "first_install": True}

    response = signup(client)
    assert response.status_code == 201
    assert response.json()["access_token"]


def test_after_the_first_account_signup_is_closed_by_default(env):
    client, Session = env
    existing_org(Session)

    assert client.get("/api/v1/auth/signup").json()["open"] is False

    response = signup(client)
    assert response.status_code == 403
    assert "invite" in response.json()["detail"]

    db = Session()
    assert db.query(Organization).count() == 1
    db.close()


def test_the_operator_can_open_signup_for_more_organizations(env, monkeypatch):
    client, Session = env
    existing_org(Session)
    monkeypatch.setenv("SEER_ALLOW_SIGNUP", "true")

    assert client.get("/api/v1/auth/signup").json() == {
        "open": True, "first_install": False,
    }
    assert signup(client).status_code == 201


# ---- what it creates ------------------------------------------------------

def test_signup_creates_an_organization_its_admin_and_signs_them_in(env):
    client, Session = env

    token = signup(client, name="  Acme   Ltd ").json()["access_token"]
    me = client.get(
        "/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"}
    ).json()

    db = Session()
    org = db.query(Organization).one()
    user = db.query(User).one()

    assert org.name == "Acme Ltd"
    assert org.slug == "acme-ltd"
    assert user.role == "ORG_ADMIN"
    assert user.is_active
    assert user.email == "owner@acme.test"
    assert user.password_hash != PASSWORD
    assert me["email"] == "owner@acme.test"
    assert me["organization_id"] == org.id
    db.close()


def test_the_new_admin_can_sign_in_with_their_password(env):
    client, _ = env
    signup(client, email="Owner@Acme.TEST")

    response = client.post(
        "/api/v1/auth/login",
        data={"username": "owner@acme.test", "password": PASSWORD},
    )
    assert response.status_code == 200
    assert response.json()["access_token"]


def test_a_new_organization_gets_the_built_in_playbooks_at_once(env):
    client, Session = env
    signup(client)

    db = Session()
    org = db.query(Organization).one()
    installed = db.query(Playbook).filter(Playbook.tenant_id == org.id).count()

    assert installed == len(playbook_library.TEMPLATES)
    assert org.playbook_library_version == playbook_library.LIBRARY_VERSION
    db.close()


def test_signup_is_audited(env):
    client, Session = env
    signup(client)

    db = Session()
    entry = db.query(AuditLog).filter(AuditLog.action == "auth.signup").one()
    assert entry.details["email"] == "owner@acme.test"
    db.close()


def test_a_new_organization_sees_nothing_of_another(env, monkeypatch):
    client, Session = env
    existing_org(Session)
    monkeypatch.setenv("SEER_ALLOW_SIGNUP", "true")

    token = signup(client).json()["access_token"]
    users = client.get(
        "/api/v1/users/", headers={"Authorization": f"Bearer {token}"}
    )

    assert users.status_code == 200
    assert [row["email"] for row in users.json()] == ["owner@acme.test"]


def test_slugs_stay_unique(env, monkeypatch):
    client, Session = env
    monkeypatch.setenv("SEER_ALLOW_SIGNUP", "true")

    signup(client, name="Acme Ltd")
    signup(client, name="Acme, Ltd.", email="other@acme.test")

    db = Session()
    assert sorted(o.slug for o in db.query(Organization)) == ["acme-ltd", "acme-ltd-2"]
    db.close()


# ---- what it refuses ------------------------------------------------------

def test_an_email_already_in_use_is_refused(env, monkeypatch):
    client, Session = env
    existing_org(Session, email="taken@acme.test")
    monkeypatch.setenv("SEER_ALLOW_SIGNUP", "true")

    response = signup(client, email="TAKEN@acme.test")
    assert response.status_code == 409

    db = Session()
    assert db.query(Organization).count() == 1
    db.close()


def test_an_organization_name_already_in_use_is_refused(env, monkeypatch):
    client, Session = env
    existing_org(Session, name="Acme Ltd")
    monkeypatch.setenv("SEER_ALLOW_SIGNUP", "true")

    assert signup(client, name="acme ltd").status_code == 409


@pytest.mark.parametrize("password", ["short", "  padded-password-123  "])
def test_a_weak_password_is_refused(env, password):
    client, Session = env

    assert signup(client, password=password).status_code == 422

    db = Session()
    assert db.query(Organization).count() == 0
    db.close()


@pytest.mark.parametrize("email", ["not-an-email", "a@b", "two@@at.test", "sp ace@x.test"])
def test_a_bad_email_is_refused(env, email):
    client, _ = env
    assert signup(client, email=email).status_code == 400


def test_a_blank_organization_name_is_refused(env):
    client, _ = env
    assert signup(client, name="   ").status_code == 400


def test_the_hourly_ceiling_stops_mass_signups(env, monkeypatch):
    client, Session = env
    monkeypatch.setenv("SEER_ALLOW_SIGNUP", "true")
    monkeypatch.setenv("SEER_SIGNUP_HOURLY_LIMIT", "2")

    assert signup(client, name="One", email="a@one.test").status_code == 201
    assert signup(client, name="Two", email="a@two.test").status_code == 201
    assert signup(client, name="Three", email="a@three.test").status_code == 429

    # Organizations older than an hour do not count.
    db = Session()
    for org in db.query(Organization):
        org.created_at = datetime.now(timezone.utc) - timedelta(hours=2)
    db.commit()
    db.close()

    assert signup(client, name="Three", email="a@three.test").status_code == 201


# ---- links lead into the dashboard ---------------------------------------

def test_invite_and_reset_links_open_the_dashboard(monkeypatch):
    monkeypatch.setattr(account_access.config, "PUBLIC_URL", "https://seer.example")

    assert account_access._link("INVITE", "abc") == (
        "https://seer.example/app/accept-invite?token=abc"
    )
    assert account_access._link("RESET", "abc") == (
        "https://seer.example/app/reset-password?token=abc"
    )


def test_the_dashboard_answers_its_own_screens(tmp_path):
    (tmp_path / "index.html").write_text("<html>dashboard</html>")
    (tmp_path / "assets").mkdir()
    (tmp_path / "assets" / "app.js").write_text("console.log(1)")

    site = FastAPI()
    site.mount("/app", DashboardFiles(directory=str(tmp_path), html=True))
    client = TestClient(site)

    for path in ("/app/", "/app/signup", "/app/accept-invite?token=x", "/app/alerts/12"):
        response = client.get(path)
        assert response.status_code == 200, path
        assert "dashboard" in response.text, path

    assert client.get("/app/assets/app.js").text == "console.log(1)"
    # A missing file is still a 404, so a broken build is visible.
    assert client.get("/app/assets/missing.js").status_code == 404
