from datetime import datetime

from sqlalchemy import JSON, BigInteger, Boolean, DateTime, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(
        primary_key=True,
        autoincrement=True
    )

    organization_id: Mapped[int] = mapped_column(
        ForeignKey("organizations.id"),
        nullable=False
    )

    email: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
        unique=True,
        index=True
    )

    password_hash: Mapped[str] = mapped_column(
        String(255),
        nullable=False
    )

    role: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
        default="ANALYST"
    )

    is_active: Mapped[bool] = mapped_column(
        nullable=False,
        default=True
    )

    # Bumped whenever the password changes or the account is deactivated.
    # Access tokens carry the value they were issued with, so raising it
    # signs the person out everywhere at once.
    # Two-step sign-in. The secret is what an authenticator app holds;
    # the backup codes are stored only as hashes, so a copy of this table
    # cannot be used to sign in.
    totp_secret: Mapped[str | None] = mapped_column(String(64), nullable=True)
    totp_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    totp_backup_codes: Mapped[list | None] = mapped_column(JSON, nullable=True)
    totp_confirmed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    # The 30-second period of the last code used to sign in. A code from
    # that period or earlier is refused, so each code works only once.
    totp_last_step: Mapped[int | None] = mapped_column(BigInteger, nullable=True)

    # Set when an administrator removed this person from the organization.
    # The row stays so the history of what they did still points somewhere.
    removed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    token_version: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
        server_default="0",
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=datetime.utcnow
    )