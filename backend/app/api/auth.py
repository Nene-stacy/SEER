from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordRequestForm
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.auth import get_current_user
from app.core.client_ip import get_client_ip
from app.services import signup, two_factor
from app.core.security import (
    create_access_token,
    create_two_factor_challenge,
    decode_two_factor_challenge,
    hash_password,
    verify_password
)
from app.core.tenant import get_db
from app.models.event import Event
from app.models.user import User
from app.schemas.auth import TokenResponse, UserResponse
from app.services.account_access import (
    consume_token,
    password_problem,
    send_reset,
    set_password,
)
from app.services.audit import record_audit
from app.services.login_protection import (
    normalize_email,
    purge_old_attempts,
    record_attempt,
    seconds_until_allowed,
)


router = APIRouter(
    prefix="/api/v1/auth",
    tags=["Authentication"]
)


# Checked against when the email is unknown, so a missing account takes
# as long to refuse as a real one. Otherwise response time reveals which
# email addresses are registered.
_DUMMY_PASSWORD_HASH = hash_password("seer-dummy-password-for-timing")


def _too_many_attempts(wait_seconds: int) -> HTTPException:
    minutes = max(1, (wait_seconds + 59) // 60)

    return HTTPException(
        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        detail=(
            "Too many failed sign-in attempts. "
            f"Try again in about {minutes} minute(s)."
        ),
        headers={"Retry-After": str(wait_seconds)}
    )


@router.post(
    "/login",
    # No fixed response model: a password alone returns a session for an
    # ordinary account and a two-step challenge for one with an
    # authenticator app, and those are different shapes.
)
def login(
    request: Request,
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db)
):

    email = normalize_email(form_data.username)
    ip_address = get_client_ip(request)

    # Applies identically to real and unknown accounts, so the answer
    # never reveals which emails are registered.
    wait = seconds_until_allowed(db, email, ip_address)

    if wait:
        raise _too_many_attempts(wait)

    user = (
        db.query(User)
        .filter(func.lower(User.email) == email)
        .first()
    )

    if user is None:
        verify_password(form_data.password, _DUMMY_PASSWORD_HASH)
        password_ok = False
    else:
        password_ok = verify_password(
            form_data.password,
            user.password_hash
        )

    if not password_ok:
        record_attempt(db, email, ip_address, succeeded=False)

        if user is not None:
            now = datetime.now(timezone.utc)

            # SEER watches itself: a failed sign-in is an ordinary
            # security event, so SEER's own brute-force detection and
            # automated response apply to attacks on SEER as well.
            db.add(
                Event(
                    tenant_id=user.organization_id,
                    timestamp=now,
                    source="seer",
                    event_type="authentication_failure",
                    severity=3,
                    action="login",
                    outcome="failure",
                    source_ip=ip_address,
                    username=user.email,
                    message=f"Failed sign-in to SEER as {user.email}",
                )
            )

            # If this failure just tripped a limit, leave an audit entry.
            db.flush()

            if seconds_until_allowed(db, email, ip_address):
                record_audit(
                    db,
                    tenant_id=user.organization_id,
                    actor_user_id=None,
                    action="auth.sign_in_blocked",
                    target_type="user",
                    target_id=str(user.id),
                    details={"ip_address": ip_address},
                )

        db.commit()

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect email or password"
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is inactive"
        )

    # The password was right. If this account has a second step, that is
    # all that has happened so far: the caller gets a short-lived marker
    # saying so, not a session.
    #
    # Nothing is recorded as a successful sign-in yet. A success clears the
    # account's failure count, so recording one here would let someone who
    # has stolen the password re-enter it between rounds of guessing codes
    # and never reach the limit. The success is recorded when the code is.
    if user.totp_enabled and user.totp_secret:
        purge_old_attempts(db)
        db.commit()

        return {
            "two_factor_required": True,
            "challenge": create_two_factor_challenge(
                user.id, user.token_version or 0
            ),
        }

    record_attempt(db, email, ip_address, succeeded=True)
    record_audit(
        db,
        tenant_id=user.organization_id,
        actor_user_id=user.id,
        action="auth.sign_in",
        target_type="user",
        target_id=str(user.id),
        details={"ip_address": ip_address},
    )
    purge_old_attempts(db)
    db.commit()

    token = create_access_token(
        user_id=user.id,
        organization_id=user.organization_id,
        role=user.role,
        token_version=user.token_version or 0,
    )

    return {
        "access_token": token,
        "token_type": "bearer"
    }


class TwoFactorLogin(BaseModel):
    challenge: str
    code: str


@router.post("/login/two-factor")
def login_two_factor(
    body: TwoFactorLogin,
    request: Request,
    db: Session = Depends(get_db),
):
    """
    The second step: the code from the authenticator app, or a backup code.

    Rate limited the same way the password step is, because this is the
    step an attacker who already has the password would attack.
    """

    ip_address = get_client_ip(request)
    claims = decode_two_factor_challenge(body.challenge)

    if claims is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="That sign-in attempt has expired. Start again.",
        )

    user = db.query(User).filter(User.id == int(claims.get("sub", 0))).first()

    if user is None or not user.is_active or not user.totp_enabled:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="That sign-in attempt is no longer valid.",
        )

    # A password change between the two steps invalidates the attempt.
    if int(claims.get("tv", 0)) != (user.token_version or 0):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="That sign-in attempt is no longer valid.",
        )

    email = normalize_email(user.email)
    wait = seconds_until_allowed(db, email, ip_address)

    if wait:
        raise _too_many_attempts(wait)

    step = two_factor.matching_step(user.totp_secret, body.code)

    # Each code works once. One from the same 30-second period as the last
    # sign-in, or earlier, has been used already: refuse it the same way
    # as a wrong code.
    if step is not None and user.totp_last_step is not None and step <= user.totp_last_step:
        step = None

    accepted = step is not None
    used_backup = False

    if accepted:
        user.totp_last_step = step

    if not accepted:
        accepted, remaining = two_factor.consume_backup_code(
            user.totp_backup_codes, body.code
        )

        if accepted:
            used_backup = True
            user.totp_backup_codes = remaining

    if not accepted:
        record_attempt(db, email, ip_address, succeeded=False)
        record_audit(
            db,
            tenant_id=user.organization_id,
            actor_user_id=user.id,
            action="auth.two_factor_failed",
            target_type="user",
            target_id=str(user.id),
            details={"ip_address": ip_address},
        )
        db.commit()

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="That code is not right. Check your authenticator app and try again.",
        )

    record_attempt(db, email, ip_address, succeeded=True)
    record_audit(
        db,
        tenant_id=user.organization_id,
        actor_user_id=user.id,
        action="auth.sign_in",
        target_type="user",
        target_id=str(user.id),
        details={"ip_address": ip_address, "two_factor": "backup" if used_backup else "code"},
    )
    db.commit()

    return {
        "access_token": create_access_token(
            user_id=user.id,
            organization_id=user.organization_id,
            role=user.role,
            token_version=user.token_version or 0,
        ),
        "token_type": "bearer",
        # Said plainly: a backup code is one of a finite set, and running
        # out means being locked out.
        "backup_codes_remaining": len(user.totp_backup_codes or []) if used_backup else None,
    }


class SignupRequest(BaseModel):
    organization_name: str = Field(min_length=1, max_length=200)
    email: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=1, max_length=128)


@router.get("/signup")
def signup_status(db: Session = Depends(get_db)) -> dict:
    """Whether this SEER takes new accounts, so the form can say so first."""

    return {
        "open": signup.signup_open(db),
        "first_install": signup.first_install(db),
    }


@router.post("/signup", status_code=status.HTTP_201_CREATED)
def create_account(
    payload: SignupRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> dict:
    """
    Create an organization and its first administrator, then sign them in.

    Unauthenticated by nature. Who may use it is decided in
    app.services.signup: the first account on a new install, and after that
    only when the operator has opened sign-up.
    """

    try:
        user = signup.create_account(
            db,
            organization_name=payload.organization_name,
            email=payload.email,
            password=payload.password,
            ip_address=get_client_ip(request),
        )
    except signup.SignupError as error:
        raise HTTPException(status_code=error.status_code, detail=error.message)

    return {
        "access_token": create_access_token(
            user_id=user.id,
            organization_id=user.organization_id,
            role=user.role,
            token_version=user.token_version or 0,
        ),
        "token_type": "bearer",
    }


@router.get(
    "/me",
    response_model=UserResponse
)
def get_me(
    current_user: User = Depends(get_current_user)
):
    return current_user

# ---- Joining SEER, and recovering an account -----------------------------
#
# These four are deliberately unauthenticated: the person using them
# either has no password yet or cannot remember it. The link in their
# email is the proof, and it works once.


class AcceptInvite(BaseModel):
    token: str = Field(min_length=10, max_length=200)
    password: str = Field(min_length=12, max_length=128)


class ForgotPassword(BaseModel):
    # A plain string on purpose: this endpoint only looks the address up,
    # and strict validation here would add a dependency for nothing.
    email: str = Field(min_length=3, max_length=255)


class ResetPassword(BaseModel):
    token: str = Field(min_length=10, max_length=200)
    password: str = Field(min_length=12, max_length=128)


@router.post("/accept-invite")
def accept_invite(
    payload: AcceptInvite,
    db: Session = Depends(get_db),
) -> dict:
    """Set a first password using an invitation link."""

    problem = password_problem(payload.password)

    if problem:
        raise HTTPException(422, problem)

    user = consume_token(db, "INVITE", payload.token)

    if user is None:
        raise HTTPException(
            400,
            "That invitation is not valid. It may have been used already "
            "or expired. Ask whoever runs SEER for a new one.",
        )

    set_password(db, user, payload.password)

    record_audit(
        db=db,
        tenant_id=user.organization_id,
        actor_user_id=user.id,
        action="INVITE_ACCEPTED",
        target_type="user",
        target_id=str(user.id),
        details={"email": user.email},
    )
    db.commit()

    return {"detail": "Your password is set. You can sign in now."}


@router.post("/forgot-password", status_code=204)
def forgot_password(
    payload: ForgotPassword,
    db: Session = Depends(get_db),
) -> None:
    """
    Ask for a reset link.

    Always answers the same way, whether or not the address belongs to an
    account. Saying "no such account" would turn this into a way to find
    out who uses SEER.
    """

    user = (
        db.query(User)
        .filter(User.email == payload.email.strip().lower())
        .first()
    )

    if user is not None and user.email:
        send_reset(db, user)


@router.post("/reset-password")
def reset_password(
    payload: ResetPassword,
    db: Session = Depends(get_db),
) -> dict:
    """Choose a new password using a reset link."""

    problem = password_problem(payload.password)

    if problem:
        raise HTTPException(422, problem)

    user = consume_token(db, "RESET", payload.token)

    if user is None:
        raise HTTPException(
            400,
            "That reset link is not valid. It may have been used already "
            "or expired. Ask for a new one.",
        )

    set_password(db, user, payload.password)

    record_audit(
        db=db,
        tenant_id=user.organization_id,
        actor_user_id=user.id,
        action="PASSWORD_RESET",
        target_type="user",
        target_id=str(user.id),
        details={"email": user.email},
    )
    db.commit()

    return {
        "detail": "Your password is changed, and any other sessions have "
        "been signed out."
    }


# --- turning two-step sign-in on and off ---------------------------------


class TwoFactorConfirm(BaseModel):
    code: str


class TwoFactorDisable(BaseModel):
    password: str


@router.post("/two-factor/setup")
def start_two_factor_setup(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Begin setting up an authenticator app.

    The secret is stored but not switched on: until a code from the app
    is confirmed, nothing about signing in changes. Otherwise a mistyped
    setup would lock somebody out of their own console.
    """

    if current_user.totp_enabled:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Two-step sign-in is already on for this account.",
        )

    secret = two_factor.new_secret()
    current_user.totp_secret = secret
    db.commit()

    return {
        "secret": secret,
        "secret_for_typing": two_factor.format_secret(secret),
        "uri": two_factor.provisioning_uri(secret, current_user.email),
    }


@router.post("/two-factor/confirm")
def confirm_two_factor(
    body: TwoFactorConfirm,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Switch it on, once a code from the app proves it is set up."""

    if not current_user.totp_secret:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Start the setup first.",
        )

    step = two_factor.matching_step(current_user.totp_secret, body.code)

    if step is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "That code is not right. Check the time on the phone is "
                "correct, then try the next code the app shows."
            ),
        )

    # The code used to switch it on counts as used, like a sign-in.
    current_user.totp_last_step = step

    codes = two_factor.new_backup_codes()
    current_user.totp_backup_codes = two_factor.hash_backup_codes(codes)
    current_user.totp_enabled = True
    current_user.totp_confirmed_at = datetime.now(timezone.utc)

    record_audit(
        db,
        tenant_id=current_user.organization_id,
        actor_user_id=current_user.id,
        action="auth.two_factor_enabled",
        target_type="user",
        target_id=str(current_user.id),
    )
    db.commit()

    return {
        "enabled": True,
        # Shown once. Only their hashes are kept, so SEER cannot show
        # them again — which is the point.
        "backup_codes": codes,
        "message": (
            "Save these somewhere safe. Each one signs you in once if you "
            "cannot reach your phone, and they cannot be shown again."
        ),
    }


@router.post("/two-factor/disable")
def disable_two_factor(
    body: TwoFactorDisable,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Turn it off. Needs the account password.

    Without that, anyone who found an unlocked laptop could remove the
    second step and keep the account.
    """

    if not verify_password(body.password, current_user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="That password is not right.",
        )

    current_user.totp_enabled = False
    current_user.totp_secret = None
    current_user.totp_backup_codes = None
    current_user.totp_confirmed_at = None

    record_audit(
        db,
        tenant_id=current_user.organization_id,
        actor_user_id=current_user.id,
        action="auth.two_factor_disabled",
        target_type="user",
        target_id=str(current_user.id),
    )
    db.commit()

    return {"enabled": False}
