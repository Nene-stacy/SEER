"""Secrets generated on first start, kept apart from .env, and never replaced."""

import os
import stat

import pytest
from cryptography.fernet import Fernet

from app.core import secret_store


@pytest.fixture
def store(tmp_path, monkeypatch):
    monkeypatch.setenv("SEER_SECRETS_DIR", str(tmp_path / "secrets"))
    for variable in ("POSTGRES_PASSWORD", "SECRET_KEY", "INTEGRATION_ENCRYPTION_KEY", "DATABASE_URL"):
        monkeypatch.delenv(variable, raising=False)
    return tmp_path / "secrets"


def test_a_new_install_gets_every_secret_generated(store):
    outcome = secret_store.init()

    assert outcome == {name: "generated" for name in secret_store.SECRETS}
    assert len(secret_store.get("secret_key")) >= 64
    assert len(secret_store.get("postgres_password")) >= 32
    Fernet(secret_store.get("integration_encryption_key").encode())  # a usable key


def test_secrets_are_never_replaced_once_made(store):
    secret_store.init()
    first = {name: secret_store.get(name) for name in secret_store.SECRETS}

    assert secret_store.init() == {name: "kept" for name in secret_store.SECRETS}
    assert {name: secret_store.get(name) for name in secret_store.SECRETS} == first


def test_an_existing_install_keeps_the_values_from_env(store, monkeypatch):
    # Its database was created with this password and its credentials were
    # encrypted with this key; new ones would lock SEER out of both.
    key = Fernet.generate_key().decode()
    monkeypatch.setenv("POSTGRES_PASSWORD", "change-me")
    monkeypatch.setenv("SECRET_KEY", "the-old-secret-key")
    monkeypatch.setenv("INTEGRATION_ENCRYPTION_KEY", key)

    outcome = secret_store.init()

    assert set(outcome.values()) == {"copied from the environment"}
    assert (store / "postgres_password").read_text() == "change-me"
    assert (store / "secret_key").read_text() == "the-old-secret-key"
    assert (store / "integration_encryption_key").read_text() == key


def test_the_environment_wins_over_the_stored_value(store, monkeypatch):
    secret_store.init()
    monkeypatch.setenv("SECRET_KEY", "rotated-by-the-operator")

    assert secret_store.get("secret_key") == "rotated-by-the-operator"


def test_only_the_database_password_is_readable_by_other_users(store):
    secret_store.init()

    for name in secret_store.SECRETS:
        mode = stat.S_IMODE(os.stat(store / name).st_mode)
        if name == "postgres_password":
            assert mode == 0o644
        else:
            assert mode == 0o600, name


def test_nothing_secret_is_printed(store, capsys, monkeypatch):
    import runpy
    import sys

    monkeypatch.setattr(sys, "argv", ["secret_store", "init"])
    runpy.run_module("app.core.secret_store", run_name="__main__")

    printed = capsys.readouterr().out
    for name in secret_store.SECRETS:
        assert secret_store.get(name) not in printed
    assert "postgres_password: generated" in printed


def test_the_database_address_is_built_from_the_stored_password(store, monkeypatch):
    monkeypatch.setenv("POSTGRES_PASSWORD", "p@ss/word%1")
    monkeypatch.setenv("POSTGRES_USER", "seer")
    monkeypatch.setenv("POSTGRES_DB", "seer")
    secret_store.init()
    monkeypatch.delenv("POSTGRES_PASSWORD")

    url = secret_store.database_url()

    # The password is quoted, so "@", "/" and "%" cannot break the address.
    assert url == "postgresql+psycopg://seer:p%40ss%2Fword%251@db:5432/seer"


def test_an_explicit_database_url_still_wins(store, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "sqlite://")

    assert secret_store.database_url() == "sqlite://"


def test_a_missing_secret_says_how_to_fix_it(store):
    with pytest.raises(RuntimeError, match="secret_store init"):
        secret_store.require("secret_key")
