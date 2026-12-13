"""
Joining SEER, and recovering an account.

Before this, an admin created a user with a password of the admin's own
choosing and had to pass it on by hand, and a forgotten password could
not be recovered at all. That made SEER a one-person tool.

The rules here are the ones that matter for account recovery:

  * Only a hash of each link is stored, so a copy of the database does
    not let anyone take over an account.
  * A link works once and then expires, and it expires on a timer too.
  * Asking for a reset never reveals whether an account exists.
  * Setting a password signs that person out everywhere, because a reset
    after a break-in must end the intruder's session as well.
"""

import hashlib
import logging
import secrets
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from app.core import notification_config as config
from app.core.security import hash_password
from app.models.account_token import AccountToken
from app.models.user import User
from app.services.notification_channels import send_email

logger = logging.getLogger(__name__)

# An invite has to survive a weekend and a holiday.
INVITE_LIFETIME = timedelta(days=7)

# A reset should not. The person is asking for it now.
RESET_LIFETIME = timedelta(hours=1)

# Caps how often one account can trigger emails, so the form cannot be
# used to flood somebody's inbox.
MAX_REQUESTS_PER_HOUR = 5

MIN_PASSWORD_LENGTH = 12


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(value: datetime | None) -> datetime | None:
    if value is None:
        return None

    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)

    return value.astimezone(timezone.utc)


def _fingerprint(token: str) -> str:
    """
    The stored form of a link.

    A plain SHA-256 is right here, unlike for passwords: the token is 256
    bits of randomness, so there is nothing to guess and no need to make
    verification slow.
    """

    return hashlib.sha256(token.encode()).hexdigest()


def _link(purpose: str, token: str) -> str:
    base = config.PUBLIC_URL or ""
    path = "accept-invite" if purpose == "INVITE" else "reset-password"

    # The dashboard lives at /app; the site's root is the public landing page.
    return f"{base}/app/{path}?token={token}" if base else f"/app/{path}?token={token}"


def _too_many_requests(db: Session, user_id: int) -> bool:
    recent = (
        db.query(AccountToken)
        .filter(
            AccountToken.user_id == user_id,
            AccountToken.created_at > _now() - timedelta(hours=1),
        )
        .count()
    )

    return recent >= MAX_REQUESTS_PER_HOUR


def issue_token(db: Session, user: User, purpose: str) -> str:
    """
    Create a link for this person and return it once.

    The caller must send it immediately: it cannot be recovered later,
    which is the point.
    """

    token = secrets.token_urlsafe(32)
    lifetime = INVITE_LIFETIME if purpose == "INVITE" else RESET_LIFETIME

    # Any earlier unused link for the same purpose stops working, so only
    # the newest email is live.
    (
        db.query(AccountToken)
        .filter(
            AccountToken.user_id == user.id,
            AccountToken.purpose == purpose,
            AccountToken.used_at.is_(None),
        )
        .update({AccountToken.used_at: _now()}, synchronize_session=False)
    )

    db.add(
        AccountToken(
            user_id=user.id,
            purpose=purpose,
            token_hash=_fingerprint(token),
            expires_at=_now() + lifetime,
        )
    )
    db.commit()

    return token


def send_invite(
    db: Session,
    user: User,
    invited_by: str | None = None,
) -> tuple[str | None, str | None]:
    """
    Email someone their link to join.

    Returns (error, link). The link comes back only when sending failed,
    so an admin can pass it on by hand. Without that, a SEER with no mail
    server could create accounts nobody could ever activate.
    """

    if _too_many_requests(db, user.id):
        return (
            "Too many invitations have been sent to this address recently.",
            None,
        )

    token = issue_token(db, user, "INVITE")
    link = _link("INVITE", token)

    body = (
        f"You have been given access to SEER, the security monitoring system"
        f"{f' by {invited_by}' if invited_by else ''}.\n\n"
        "Choose your password to finish setting up your account:\n\n"
        f"{link}\n\n"
        f"The link works once and expires in {INVITE_LIFETIME.days} days.\n\n"
        "If you were not expecting this, you can ignore it: the account "
        "cannot be used until a password is set."
    )

    error = send_email(user.email, "Your SEER account", body)

    return (error, link if error else None)


def send_reset(db: Session, user: User) -> str | None:
    """Email someone a link to choose a new password."""

    if _too_many_requests(db, user.id):
        # Not reported to the person asking: that would confirm the
        # address exists and let someone probe for accounts.
        logger.info("Reset requests throttled for user %s", user.id)
        return None

    token = issue_token(db, user, "RESET")
    link = _link("RESET", token)

    hours = int(RESET_LIFETIME.total_seconds() // 3600)

    body = (
        "Someone asked to reset the password on your SEER account.\n\n"
        "Choose a new password here:\n\n"
        f"{link}\n\n"
        f"The link works once and expires in {hours} hour"
        f"{'s' if hours != 1 else ''}.\n\n"
        "If this was not you, no action is needed and your password has "
        "not changed. Tell whoever runs SEER if you did not expect it."
    )

    return send_email(user.email, "Reset your SEER password", body)


def reset_for_admin(
    db: Session,
    user: User,
    requested_by: str,
) -> tuple[str | None, str | None]:
    """
    A password-reset link an administrator asked for on someone's behalf.

    Emailed to the person when email works. Returns (error, link), the link
    only when sending failed, the same way invitations work: on a SEER with
    no mail server, someone who forgot their password otherwise has no way
    back in at all.
    """

    if _too_many_requests(db, user.id):
        return ("Too many links have been made for this account in the last hour.", None)

    token = issue_token(db, user, "RESET")
    link = _link("RESET", token)
    hours = int(RESET_LIFETIME.total_seconds() // 3600)

    body = (
        f"{requested_by} asked SEER for a new password link for your account.\n\n"
        "Choose a new password here:\n\n"
        f"{link}\n\n"
        f"The link works once and expires in {hours} hour{'s' if hours != 1 else ''}. "
        "Setting a new password signs you out everywhere else."
    )

    error = send_email(user.email, "Choose a new SEER password", body)

    return (error, link if error else None)


def consume_token(db: Session, purpose: str, token: str) -> User | None:
    """
    Check a link and mark it used. Returns the person, or None.

    The same answer for every kind of failure, so a caller cannot learn
    whether a link was wrong, already used or merely late.
    """

    if not token:
        return None

    record = (
        db.query(AccountToken)
        .filter(
            AccountToken.token_hash == _fingerprint(token),
            AccountToken.purpose == purpose,
        )
        .first()
    )

    if record is None or record.used_at is not None:
        return None

    if _aware(record.expires_at) <= _now():
        return None

    user = db.get(User, record.user_id)

    if user is None:
        return None

    record.used_at = _now()
    db.commit()

    return user


def set_password(db: Session, user: User, password: str) -> None:
    """
    Set a password and end every existing session for that person.

    The second part matters: a reset after a break-in has to remove the
    intruder, not just change what the owner types.
    """

    user.password_hash = hash_password(password)
    user.token_version = (user.token_version or 0) + 1

    # An invited account is inactive until it has a password of its own.
    user.is_active = True

    db.commit()


def password_problem(password: str) -> str | None:
    """A readable reason a password is not acceptable, or None."""

    if len(password) < MIN_PASSWORD_LENGTH:
        return f"Use at least {MIN_PASSWORD_LENGTH} characters."

    if password.strip() != password:
        return "Remove the spaces at the start or end."

    return None
