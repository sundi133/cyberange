"""Multi-factor authentication - TOTP + one-time backup codes (stdlib only).

Implements RFC 6238 time-based one-time passwords (HMAC-SHA1, 30-second step,
6 digits) and a set of single-use backup codes, with no third-party dependency
so it runs in an air-gapped deployment. Secrets are base32 (RFC 4648) so any
standard authenticator app (Google Authenticator, Authy, FreeOTP, Aegis, ...)
can consume the otpauth:// enrolment URI.

QR rendering of that URI is in `qrsvg.py`; this module stays pure protocol.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

STEP_SECONDS = 30
DIGITS = 6
_BACKUP_CODE_COUNT = 10


# ----------------------------------------------------------------- secrets ----
def new_secret(nbytes: int = 20) -> str:
    """A fresh base32 TOTP secret (20 bytes = 160 bits, RFC 4226 recommended)."""
    return base64.b32encode(secrets.token_bytes(nbytes)).decode("ascii").rstrip("=")


def _b32decode(secret: str) -> bytes:
    s = secret.strip().replace(" ", "").upper()
    pad = (-len(s)) % 8
    return base64.b32decode(s + ("=" * pad))


# -------------------------------------------------------------------- TOTP ----
def hotp(secret: str, counter: int, digits: int = DIGITS) -> str:
    """RFC 4226 HOTP value for a counter."""
    key = _b32decode(secret)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def totp(secret: str, at: float | None = None, step: int = STEP_SECONDS,
         digits: int = DIGITS) -> str:
    """Current TOTP value."""
    at = time.time() if at is None else at
    return hotp(secret, int(at // step), digits)


def verify_totp(secret: str, code: str, at: float | None = None,
                window: int = 1, step: int = STEP_SECONDS, digits: int = DIGITS) -> bool:
    """True if `code` is valid now or within +/- `window` steps (clock skew).

    Comparison is constant-time per candidate.
    """
    code = (code or "").strip().replace(" ", "")
    if not code.isdigit() or len(code) != digits:
        return False
    at = time.time() if at is None else at
    counter = int(at // step)
    for drift in range(-window, window + 1):
        if hmac.compare_digest(hotp(secret, counter + drift, digits), code):
            return True
    return False


# ----------------------------------------------- otpauth:// enrolment URI ----
def provisioning_uri(secret: str, account: str, issuer: str = "CyberRange") -> str:
    """otpauth:// URI an authenticator app scans (or the user types manually)."""
    label = quote(f"{issuer}:{account}", safe=":")
    params = (f"secret={secret}&issuer={quote(issuer)}"
              f"&algorithm=SHA1&digits={DIGITS}&period={STEP_SECONDS}")
    return f"otpauth://totp/{label}?{params}"


# ------------------------------------------------------------- backup codes ----
def _norm_backup(code: str) -> str:
    return (code or "").strip().upper().replace("-", "").replace(" ", "")


def generate_backup_codes(n: int = _BACKUP_CODE_COUNT) -> list[str]:
    """Human-friendly one-time codes, formatted XXXX-XXXX (unambiguous alphabet)."""
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no I/O/0/1
    codes = []
    for _ in range(n):
        raw = "".join(secrets.choice(alphabet) for _ in range(8))
        codes.append(f"{raw[:4]}-{raw[4:]}")
    return codes


def hash_backup_codes(codes: list[str], salt: str | None = None) -> tuple[list[str], str]:
    """Return (hashed_list, salt_hex). Codes are stored salted-hashed, never raw."""
    if salt is None:
        salt = secrets.token_hex(16)
    hashed = [_hash_one(c, salt) for c in codes]
    return hashed, salt


def _hash_one(code: str, salt: str) -> str:
    return hashlib.sha256((salt + _norm_backup(code)).encode("utf-8")).hexdigest()


def match_backup_code(code: str, hashed: list[str], salt: str) -> int:
    """Index of the matching unused code, or -1. Caller removes it (single use)."""
    candidate = _hash_one(code, salt)
    for i, h in enumerate(hashed):
        if hmac.compare_digest(h, candidate):
            return i
    return -1
