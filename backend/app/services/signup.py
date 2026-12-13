"""
Creating an account: a new organization with its first administrator.

Who may sign up is deliberately narrow by default:

  * The very first account on a fresh SEER install is always allowed.
    Without it, a new install has nobody who can sign in.
  * After that, new organizations can be created only when the operator
    sets SEER_ALLOW_SIGNUP=true, for a SEER that hosts several companies.
    A company running SEER for itself leaves it off, so nobody who can
    reach the server can create an organization on it. Their own people
    join by invitation from an administrator instead.

Even when sign-up is open, the number of new organizations per hour is
capped, so the form cannot be used to fill the database.
"""

import os
import re
from datetime import datetime, timedelta, timezone

from sqlalchemy import func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.permissions import ORG_ADMIN
from app.core.security import hash_password
from app.models.organization import Organization
from app.models.user import User
from app.services import playbook_library
from app.services.account_access import password_problem
from app.services.audit import record_audit


DEFAULT_HOURLY_LIMIT = 20

_EMAIL = re.compile(r"^[^@\s]{1,64}@[^@\s]+\.[^@\s]{2,}$")


class SignupError(Exception):
    """A reason the account was not created, worded for the person."""

    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def _allowed_by_operator() -> bool:
    return os.getenv("SEER_ALLOW_SIGNUP", "false").strip().lower() in (
        "1", "true", "yes", "on",
    )


def _hourly_limit() -> int:
    try:
        return max(1, int(os.getenv("SEER_SIGNUP_HOURLY_LIMIT", "") or DEFAULT_HOURLY_LIMIT))
    except ValueError:
        return DEFAULT_HOURLY_LIMIT


def first_install(db: Session) -> bool:
    """True when no organization exists yet."""

    return db.query(Organization.id).first() is None


def signup_open(db: Session) -> bool:
    return first_install(db) or _allowed_by_operator()


def slug_for(db: Session, name: str) -> str:
    """A unique, URL-safe short name for an organization."""

    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:80] or "organization"
    slug = base
    number = 2

    while db.query(Organization.id).filter(Organization.slug == slug).first():
        slug = f"{base}-{number}"
        number += 1

    return slug


def create_account(
    db: Session,
    organization_name: str,
    email: str,
    password: str,
    ip_address: str | None = None,
) -> User:
    """Create the organization and its administrator, or raise SignupError."""

    if not signup_open(db):
        raise SignupError(
            "This SEER does not take new sign-ups. Ask whoever runs it to "
            "invite you, or sign in if you already have an account.",
            status_code=403,
        )

    name = " ".join(organization_name.split())
    email = email.strip().lower()

    if len(name) < 2:
        raise SignupError("Enter your organization's name.")

    if len(name) > 120:
        raise SignupError("Use an organization name of 120 characters or fewer.")

    if not _EMAIL.match(email) or len(email) > 255:
        raise SignupError("Enter a valid email address.")

    problem = password_problem(password)

    if problem:
        raise SignupError(problem, status_code=422)

    # A ceiling, not a per-person limit: it stops a script from creating
    # thousands of organizations, which is the harm open sign-up invites.
    hour_ago = datetime.now(timezone.utc) - timedelta(hours=1)
    recent = (
        db.query(func.count(Organization.id))
        .filter(Organization.created_at >= hour_ago)
        .scalar()
    ) or 0

    if recent >= _hourly_limit():
        raise SignupError(
            "Too many new accounts were created in the last hour. "
            "Try again later.",
            status_code=429,
        )

    taken = (
        db.query(User.id).filter(func.lower(User.email) == email).first()
    )

    if taken:
        raise SignupError(
            "That email address cannot be used to create an account. If it "
            "is yours, sign in or reset your password instead.",
            status_code=409,
        )

    if (
        db.query(Organization.id)
        .filter(func.lower(Organization.name) == name.lower())
        .first()
    ):
        raise SignupError(
            "That organization name is already in use. Add something that "
            "sets yours apart, such as your city or domain.",
            status_code=409,
        )

    organization = Organization(
        name=name,
        slug=slug_for(db, name),
        created_at=datetime.now(timezone.utc),
    )
    db.add(organization)

    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise SignupError(
            "That organization name is already in use.", status_code=409
        )

    user = User(
        organization_id=organization.id,
        email=email,
        password_hash=hash_password(password),
        role=ORG_ADMIN,
        is_active=True,
        created_at=datetime.now(timezone.utc),
    )
    db.add(user)

    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise SignupError(
            "That email address cannot be used to create an account.",
            status_code=409,
        )

    # Built-in response playbooks from the first minute, rather than
    # waiting for the scheduler's next pass.
    playbook_library.install_for(db, organization)

    record_audit(
        db,
        tenant_id=organization.id,
        actor_user_id=user.id,
        action="auth.signup",
        target_type="organization",
        target_id=str(organization.id),
        details={"email": email, "ip_address": ip_address},
    )

    db.commit()
    db.refresh(user)

    return user
