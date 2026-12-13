"""
Two-step sign-in.

A stolen password is how most break-ins start, and SEER is the one
account that can switch off an organization's monitoring and unblock an
attacker's address. It is worth a second step.

This implements TOTP (RFC 6238) directly rather than adding a dependency
for it: it is a counter, an HMAC and a truncation, and the standard has
not changed since 2011. Codes work with any authenticator app.

Backup codes exist because the realistic failure here is not an attacker
— it is somebody's phone in a drawer with a flat battery, and an
organization locked out of its own security console at the moment it
needs it.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from typing import Iterable
from urllib.parse import quote


# The defaults every authenticator app assumes. Changing any of them
# means codes that silently never match.
DIGITS = 6
PERIOD = 30

# One step either side, so a code still works when the phone's clock and
# the server's are a few seconds apart. Wider than this starts to matter
# for an attacker guessing.
DRIFT_STEPS = 1

BACKUP_CODE_COUNT = 10


def new_secret() -> str:
    """A fresh shared secret, in the base32 form the apps expect."""

    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _code_at(secret: str, counter: int) -> str:
    # Base32 from an authenticator app may arrive without its padding or
    # in lower case.
    padded = secret.strip().replace(" ", "").upper()
    padded += "=" * (-len(padded) % 8)

    try:
        key = base64.b32decode(padded, casefold=True)
    except Exception:
        return ""

    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    truncated = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF

    return str(truncated % (10**DIGITS)).zfill(DIGITS)


def current_code(secret: str, at: float | None = None) -> str:
    """The code an authenticator app is showing right now. Used in tests."""

    return _code_at(secret, int((at if at is not None else time.time()) // PERIOD))


def matching_step(secret: str, code: str, at: float | None = None) -> int | None:
    """
    The 30-second period this code belongs to, or None if it matches none.

    Knowing the period lets a sign-in refuse a code that has been used
    already: a code seen over someone's shoulder, or relayed by a phishing
    page, must not open a second session.
    """

    cleaned = (code or "").strip().replace(" ", "").replace("-", "")

    if not cleaned.isdigit() or len(cleaned) != DIGITS:
        return None

    counter = int((at if at is not None else time.time()) // PERIOD)
    found = None

    for step in range(-DRIFT_STEPS, DRIFT_STEPS + 1):
        expected = _code_at(secret, counter + step)

        # Compared in constant time, and every period is checked even after
        # a match, so timing reveals neither how much of a guess was right
        # nor which period it matched.
        if expected and hmac.compare_digest(expected, cleaned) and found is None:
            found = counter + step

    return found


def verify_code(secret: str, code: str, at: float | None = None) -> bool:
    """Whether this code matches, allowing for a little clock drift."""

    return matching_step(secret, code, at) is not None


def provisioning_uri(secret: str, email: str, issuer: str = "SEER") -> str:
    """
    The otpauth:// address an authenticator app reads from a QR code, and
    which can also be pasted into one by hand.
    """

    # The colon separates issuer from account and stays literal; the
    # rest is encoded. Apps are strict about this.
    label = quote(f"{issuer}:{email}", safe=":")

    return (
        f"otpauth://totp/{label}"
        f"?secret={secret}&issuer={quote(issuer)}"
        f"&algorithm=SHA1&digits={DIGITS}&period={PERIOD}"
    )


def format_secret(secret: str) -> str:
    """Grouped into fours, because people type this one in by hand."""

    return " ".join(secret[index : index + 4] for index in range(0, len(secret), 4))


def new_backup_codes(count: int = BACKUP_CODE_COUNT) -> list[str]:
    """
    Codes to print and keep, for when the phone is unavailable.

    Shown once. Only their hashes are stored, so SEER cannot show them
    again later and neither can anyone who reads the database.
    """

    return [
        f"{secrets.randbelow(10**5):05d}-{secrets.randbelow(10**5):05d}"
        for _ in range(count)
    ]


def hash_backup_code(code: str) -> str:
    cleaned = (code or "").strip().replace(" ", "").replace("-", "")

    return hashlib.sha256(cleaned.encode()).hexdigest()


def hash_backup_codes(codes: Iterable[str]) -> list[str]:
    return [hash_backup_code(code) for code in codes]


def consume_backup_code(stored: list[str] | None, code: str) -> tuple[bool, list[str]]:
    """
    Check a backup code and return the list without it.

    Single use: a code that has been used is removed, so one written down
    and later found by somebody else is worth nothing if it has been used.
    """

    remaining = list(stored or [])
    attempt = hash_backup_code(code)

    for index, candidate in enumerate(remaining):
        if hmac.compare_digest(candidate, attempt):
            remaining.pop(index)
            return True, remaining

    return False, remaining
