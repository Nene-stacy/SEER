import secrets


from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.permissions import require_roles, ORG_ADMIN, ANALYST, VIEWER
from app.core.security import hash_password
from app.core.tenant import get_db
from app.models.user import User
from pydantic import BaseModel, Field

from app.schemas.users import UserCreate, UserSummary
from app.services.account_access import INVITE_LIFETIME, reset_for_admin, send_invite
from app.services.audit import record_audit
from app.services import user_removal


router = APIRouter(
    prefix="/api/v1/users",
    tags=["Organization Users"],
)


@router.get("/", response_model=list[UserSummary])
def list_users(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN)),
):
    return (
        db.query(User)
        .filter(
            User.organization_id == current_user.organization_id,
            # Removed people stay in the database for the history, not here.
            User.removed_at.is_(None),
        )
        .order_by(User.id)
        .all()
    )


@router.post(
    "/",
    response_model=UserSummary,
    status_code=status.HTTP_201_CREATED,
)
def create_user(
    payload: UserCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN)),
):
    email = payload.email.strip().lower()

    if "@" not in email or email.startswith("@") or email.endswith("@"):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="A valid email address is required",
        )

    user = User(
        organization_id=current_user.organization_id,
        email=email,
        password_hash=hash_password(payload.password),
        role=payload.role,
        is_active=True,
    )

    db.add(user)

    try:
        db.flush()

        record_audit(
            db=db,
            tenant_id=current_user.organization_id,
            actor_user_id=current_user.id,
            action="USER_CREATED",
            target_type="user",
            target_id=str(user.id),
            details={"role": user.role},
        )

        db.commit()
        db.refresh(user)

    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A user with this email already exists",
        )

    return user


@router.patch("/{user_id}/deactivate", response_model=UserSummary)
def deactivate_user(
    user_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN)),
):
    if user_id == current_user.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="You cannot deactivate your own account here",
        )

    target = (
        db.query(User)
        .filter(
            User.id == user_id,
            User.organization_id == current_user.organization_id,
        )
        .first()
    )

    if target is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    if not target.is_active:
        return target

    if target.role == ORG_ADMIN:
        other_active_admins = (
            db.query(User)
            .filter(
                User.organization_id == current_user.organization_id,
                User.role == ORG_ADMIN,
                User.is_active.is_(True),
                User.id != target.id,
            )
            .count()
        )

        if other_active_admins == 0:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Cannot deactivate the organization's last active administrator",
            )

    target.is_active = False

    # Ends any session they already have open. Without this, a token keeps
    # working for up to an hour after someone is deactivated.
    target.token_version = (target.token_version or 0) + 1

    record_audit(
        db=db,
        tenant_id=current_user.organization_id,
        actor_user_id=current_user.id,
        action="USER_DEACTIVATED",
        target_type="user",
        target_id=str(target.id),
        details={"role": target.role},
    )

    db.commit()
    db.refresh(target)

    return target


class RoleChange(BaseModel):
    role: str


def _org_user(db: Session, organization_id: int, user_id: int) -> User:
    target = (
        db.query(User)
        .filter(
            User.id == user_id,
            User.organization_id == organization_id,
            # A removed person cannot be reactivated, promoted or reset.
            User.removed_at.is_(None),
        )
        .first()
    )

    if target is None:
        raise HTTPException(status_code=404, detail="User not found")

    return target


def _other_active_admins(db: Session, organization_id: int, user_id: int) -> int:
    return (
        db.query(User)
        .filter(
            User.organization_id == organization_id,
            User.role == ORG_ADMIN,
            User.is_active.is_(True),
            User.id != user_id,
        )
        .count()
    )


@router.get("/assignable", response_model=list[UserSummary])
def list_assignable_users(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN, ANALYST)),
):
    """Active admins and analysts who can own incidents."""

    return (
        db.query(User)
        .filter(
            User.organization_id == current_user.organization_id,
            User.is_active.is_(True),
            User.role.in_((ORG_ADMIN, ANALYST)),
        )
        .order_by(User.email.asc())
        .all()
    )


@router.patch("/{user_id}/role", response_model=UserSummary)
def change_user_role(
    user_id: int,
    payload: RoleChange,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN)),
):
    role = payload.role.strip().upper()

    if role not in (ORG_ADMIN, ANALYST, "VIEWER"):
        raise HTTPException(status_code=422, detail="Role must be ORG_ADMIN, ANALYST or VIEWER")

    if user_id == current_user.id:
        raise HTTPException(status_code=400, detail="You cannot change your own role")

    target = _org_user(db, current_user.organization_id, user_id)

    if (
        target.role == ORG_ADMIN
        and role != ORG_ADMIN
        and target.is_active
        and _other_active_admins(db, current_user.organization_id, target.id) == 0
    ):
        raise HTTPException(
            status_code=409,
            detail="Cannot remove the organization's last active administrator",
        )

    previous = target.role
    target.role = role

    record_audit(
        db=db,
        tenant_id=current_user.organization_id,
        actor_user_id=current_user.id,
        action="USER_ROLE_CHANGED",
        target_type="user",
        target_id=str(target.id),
        details={"previous_role": previous, "new_role": role},
    )

    db.commit()
    db.refresh(target)

    return target


@router.patch("/{user_id}/reactivate", response_model=UserSummary)
def reactivate_user(
    user_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN)),
):
    target = _org_user(db, current_user.organization_id, user_id)

    if not target.is_active:
        target.is_active = True

        record_audit(
            db=db,
            tenant_id=current_user.organization_id,
            actor_user_id=current_user.id,
            action="USER_REACTIVATED",
            target_type="user",
            target_id=str(target.id),
        )

        db.commit()
        db.refresh(target)

    return target


class InviteRequest(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    role: str = Field(default=ANALYST)


@router.post("/invite", status_code=status.HTTP_201_CREATED)
def invite_user(
    payload: InviteRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN)),
) -> dict:
    """
    Invite someone by email, so they choose their own password.

    The alternative, which SEER had until now, was for an admin to pick a
    password on someone else's behalf and pass it on by hand. That means
    the admin knows it, it travels over chat, and it is rarely changed.
    """

    email = payload.email.strip().lower()

    if "@" not in email or email.startswith("@") or email.endswith("@"):
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "A valid email address is required.",
        )

    if payload.role not in (ORG_ADMIN, ANALYST, VIEWER):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Unknown role.")

    existing = db.query(User).filter(User.email == email).first()

    if existing is not None:
        # Re-inviting someone who never accepted is useful; re-inviting an
        # active account would be a way to take it over.
        if existing.is_active:
            raise HTTPException(
                status.HTTP_409_CONFLICT,
                "Someone already uses that address. They can reset their "
                "own password from the sign-in page.",
            )

        if existing.organization_id != current_user.organization_id:
            raise HTTPException(
                status.HTTP_409_CONFLICT,
                "That address belongs to another organization.",
            )

        user = existing
    else:
        user = User(
            organization_id=current_user.organization_id,
            email=email,
            # No usable password until they set one. Unguessable rather
            # than empty, so the account cannot be signed into meanwhile.
            password_hash=hash_password(secrets.token_urlsafe(32)),
            role=payload.role,
            is_active=False,
        )
        db.add(user)
        db.flush()

    error, link = send_invite(db, user, invited_by=current_user.email)

    record_audit(
        db=db,
        tenant_id=current_user.organization_id,
        actor_user_id=current_user.id,
        action="USER_INVITED",
        target_type="user",
        target_id=str(user.id),
        details={"email": email, "role": user.role, "email_sent": error is None},
    )
    db.commit()

    if error:
        # The account exists and the link is valid, so the admin gets the
        # link to pass on. Otherwise a SEER with no mail server could
        # create accounts that nobody could ever activate.
        return {
            "user_id": user.id,
            "email_sent": False,
            "invite_link": link,
            "detail": (
                f"The account was created but the email could not be sent: "
                f"{error} Send this link to them yourself; it works once "
                f"and expires in {INVITE_LIFETIME.days} days."
            ),
        }

    return {
        "user_id": user.id,
        "email_sent": True,
        "detail": f"An invitation was sent to {email}.",
    }


@router.post("/{user_id}/reset-link")
def password_reset_link(
    user_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN)),
) -> dict:
    """
    Give someone in this organization a link to choose a new password.

    Emailed to them when this SEER can send email. Otherwise the link is
    returned so the administrator can pass it on, because without a mail
    server "Forgot your password?" can reach nobody. The administrator
    never sees or sets the password itself.
    """

    target = _org_user(db, current_user.organization_id, user_id)

    if not target.is_active:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "That account is not active. Reactivate it first, or invite them again.",
        )

    error, link = reset_for_admin(db, target, requested_by=current_user.email)

    if error and link is None:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, error)

    record_audit(
        db=db,
        tenant_id=current_user.organization_id,
        actor_user_id=current_user.id,
        action="PASSWORD_RESET_LINK",
        target_type="user",
        target_id=str(target.id),
        details={"email": target.email, "email_sent": error is None},
    )
    db.commit()

    if error is None:
        return {"email_sent": True, "detail": f"A link to choose a new password was emailed to {target.email}."}

    return {
        "email_sent": False,
        "reset_link": link,
        "detail": (
            f"Email is not set up on this SEER, so send this link to {target.email} yourself. "
            "It works once and expires in an hour."
        ),
    }


@router.delete("/{user_id}")
def remove_user(
    user_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN)),
) -> dict:
    """
    Remove someone from the organization for good.

    Someone with no history is deleted; anyone else is emptied and hidden so
    the record of what they did stays intact. See app.services.user_removal.
    """

    if user_id == current_user.id:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "You cannot remove your own account. Ask another administrator.",
        )

    target = _org_user(db, current_user.organization_id, user_id)

    if (
        target.role == ORG_ADMIN
        and target.is_active
        and _other_active_admins(db, current_user.organization_id, target.id) == 0
    ):
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "This is the organization's only active administrator. Make someone else an administrator first.",
        )

    email = target.email
    outcome = user_removal.remove(db, target)

    record_audit(
        db=db,
        tenant_id=current_user.organization_id,
        actor_user_id=current_user.id,
        action="USER_REMOVED",
        target_type="user",
        target_id=str(user_id),
        details={"email": email, "outcome": outcome},
    )
    db.commit()

    return {"removed": True, "outcome": outcome, "detail": f"{email} has been removed."}
