"""
SEER's own secrets, generated on first start and kept apart from .env.

Asking every installer to generate three random keys by hand and paste them
into .env goes wrong in predictable ways: weak values, the example's
"change-me" left in place, and a file full of secrets copied between
machines. Instead, `python -m app.core.secret_store init` runs once before
anything else starts (the "secrets" service in compose.yaml) and writes any
secret that does not exist yet into SEER_SECRETS_DIR, a Docker volume of its
own. Every later start finds them there.

Where a value comes from, in order:

  1. The environment, if set. Installs that already keep these in .env go
     on working unchanged, and an operator can still rotate one that way.
  2. The file in SEER_SECRETS_DIR.

When `init` creates a missing file it seeds it from the environment if the
value is set there. That matters on an existing install: the database was
created with the password in .env, and stored credentials are encrypted with
the key in .env; generating new ones would lock SEER out of both.

The volume is the one thing that must be backed up with the database. Losing
it loses the encryption key, and with it every stored integration credential.
"""

from __future__ import annotations

import base64
import os
import secrets
import sys
from pathlib import Path


def _fernet_key() -> str:
    return base64.urlsafe_b64encode(os.urandom(32)).decode()


# name on disk -> (environment variable, how to make a new one)
SECRETS = {
    "postgres_password": ("POSTGRES_PASSWORD", lambda: secrets.token_urlsafe(32)),
    "secret_key": ("SECRET_KEY", lambda: secrets.token_urlsafe(64)),
    "integration_encryption_key": ("INTEGRATION_ENCRYPTION_KEY", _fernet_key),
}


# The database password is read by the database container, which runs as a
# different user, so it is readable by others inside the volume. The volume
# is mounted only into SEER's own containers. The rest are owner-only.
SHARED = {"postgres_password"}


def directory() -> Path:
    return Path(os.getenv("SEER_SECRETS_DIR", "/run/seer-secrets"))


def _from_environment(variable: str) -> str | None:
    # Any value already set is used exactly as it is, even a weak one: the
    # database was created with it and stored credentials were encrypted
    # with it, so replacing it would lock SEER out of both.
    value = (os.getenv(variable) or "").strip()
    return value or None


def get(name: str) -> str | None:
    """A secret's value: the environment first, then the stored file."""

    variable, _ = SECRETS[name]
    value = _from_environment(variable)

    if value:
        return value

    path = directory() / name

    try:
        stored = path.read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        return None

    return stored or None


def require(name: str) -> str:
    value = get(name)

    if not value:
        variable, _ = SECRETS[name]
        raise RuntimeError(
            f"{variable} is not set and no stored {name} was found in {directory()}. "
            "In Docker the 'secrets' service creates it on first start; outside Docker, "
            "set it in the environment or run: python -m app.core.secret_store init"
        )

    return value


def _write(path: Path, value: str, mode: int) -> None:
    """Write atomically, so a crash never leaves a half-written secret."""

    temporary = path.with_name(f".{path.name}.tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)

    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(value)
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    finally:
        if temporary.exists():
            temporary.unlink()


def init() -> dict[str, str]:
    """
    Create every secret that does not exist yet. Never replaces one.

    Returns what happened to each, by name only: "kept", "copied from the
    environment" or "generated". Values are never returned or printed.
    """

    folder = directory()
    folder.mkdir(parents=True, exist_ok=True)
    outcome: dict[str, str] = {}

    for name, (variable, generate) in SECRETS.items():
        path = folder / name

        if path.exists() and path.read_text(encoding="utf-8").strip():
            outcome[name] = "kept"
            continue

        from_environment = _from_environment(variable)
        _write(path, from_environment or generate(), 0o644 if name in SHARED else 0o600)
        outcome[name] = "copied from the environment" if from_environment else "generated"

    return outcome


def database_url() -> str:
    """
    The database address. DATABASE_URL wins when set (tests and installs
    that set it by hand); otherwise it is built from POSTGRES_* and the
    stored password, so the password never has to be written anywhere else.
    """

    explicit = (os.getenv("DATABASE_URL") or "").strip()

    if explicit:
        return explicit

    from urllib.parse import quote

    user = os.getenv("POSTGRES_USER", "seer")
    name = os.getenv("POSTGRES_DB", "seer")
    host = os.getenv("POSTGRES_HOST", "db")
    port = os.getenv("POSTGRES_PORT", "5432")
    password = quote(require("postgres_password"), safe="")

    return f"postgresql+psycopg://{quote(user, safe='')}:{password}@{host}:{port}/{name}"


if __name__ == "__main__":
    if sys.argv[1:] != ["init"]:
        print("usage: python -m app.core.secret_store init", file=sys.stderr)
        sys.exit(2)

    for secret_name, what in init().items():
        print(f"{secret_name}: {what}")
