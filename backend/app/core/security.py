from datetime import datetime, timedelta, timezone

import jwt
from dotenv import load_dotenv
from pwdlib import PasswordHash


load_dotenv()

from app.core import secret_store  # noqa: E402  (after load_dotenv, so .env is read first)


# From the environment if set, otherwise the key generated on first start.
SECRET_KEY = secret_store.require("secret_key")


ALGORITHM = "HS256"

ACCESS_TOKEN_EXPIRE_MINUTES = 60


password_hash = PasswordHash.recommended()


def hash_password(password: str) -> str:
    return password_hash.hash(password)


def verify_password(
    plain_password: str,
    hashed_password: str
) -> bool:
    return password_hash.verify(
        plain_password,
        hashed_password
    )


def create_access_token(
    user_id: int,
    organization_id: int,
    role: str,
    token_version: int = 0,
) -> str:

    expire = datetime.now(timezone.utc) + timedelta(
        minutes=ACCESS_TOKEN_EXPIRE_MINUTES
    )

    payload = {
        "sub": str(user_id),
        "organization_id": organization_id,
        "role": role,
        # Raising the user's token_version invalidates every token issued
        # before it, which is how a password reset or a deactivation ends
        # sessions that are already open.
        "tv": token_version,
        "exp": expire,
    }

    return jwt.encode(
        payload,
        SECRET_KEY,
        algorithm=ALGORITHM
    )


def decode_access_token(token: str) -> dict:
    return jwt.decode(
        token,
        SECRET_KEY,
        algorithms=[ALGORITHM]
    )

# How long someone has to type the code from their phone. Short, because
# this token stands between a correct password and a session.
TWO_FACTOR_CHALLENGE_MINUTES = 5


def create_two_factor_challenge(user_id: int, token_version: int = 0) -> str:
    """
    A short-lived token saying "this password was correct".

    Marked with its own purpose so it can never be presented as an access
    token: anything checking a session rejects it, and the second step
    accepts nothing else.
    """

    payload = {
        "sub": str(user_id),
        "purpose": "two_factor",
        "tv": token_version,
        "exp": datetime.now(timezone.utc)
        + timedelta(minutes=TWO_FACTOR_CHALLENGE_MINUTES),
    }

    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def decode_two_factor_challenge(token: str) -> dict | None:
    """The claims of a valid challenge, or None."""

    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    except jwt.PyJWTError:
        return None

    if payload.get("purpose") != "two_factor":
        return None

    return payload
