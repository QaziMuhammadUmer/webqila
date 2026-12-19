"""Password hashing (scrypt via stdlib) and strict HS256 JWT token utilities."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import secrets
import time
from typing import Any, Dict, Optional

_EPHEMERAL_SECRET = secrets.token_hex(32)
_MAX_SCRYPT_N = 2**20
_MIN_JWT_SECRET_LEN = 32


def validate_jwt_secret_for_env(secret_key: str, is_production: bool) -> str:
    """Require a strong explicit secret in production; disallow empty/placeholder values."""
    cleaned = (secret_key or "").strip()
    if is_production:
        if (
            len(cleaned) < _MIN_JWT_SECRET_LEN
            or cleaned.upper().startswith("CHANGE_ME")
            or cleaned.upper().startswith("MY_")
        ):
            raise RuntimeError(
                "WEBQILA_JWT_SECRET_KEY must be set to a random value of at least 32 characters in production."
            )
        return cleaned
    return cleaned or _EPHEMERAL_SECRET


def hash_password(plain_password: str) -> str:
    """Hash a password using stdlib scrypt with a per-user 16-byte random salt."""
    if not plain_password or len(plain_password) < 8:
        raise ValueError("Password must be at least 8 characters.")
    if len(plain_password) > 128:
        raise ValueError("Password must be at most 128 characters.")
    salt = os.urandom(16)
    digest = hashlib.scrypt(plain_password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return f"scrypt$16384$8$1${base64.b64encode(salt).decode()}${base64.b64encode(digest).decode()}"


def verify_password(plain_password: str, stored_hash: str) -> bool:
    """Constant-time verification for scrypt password hashes with safe parsing."""
    if not plain_password or not stored_hash or not stored_hash.startswith("scrypt$"):
        return False
    parts = stored_hash.split("$")
    if len(parts) != 6:
        return False
    _, n_s, r_s, p_s, salt_b64, expected_b64 = parts
    try:
        n_val, r_val, p_val = int(n_s), int(r_s), int(p_s)
        if not (1024 <= n_val <= _MAX_SCRYPT_N and 1 <= r_val <= 32 and 1 <= p_val <= 16):
            return False
        salt = base64.b64decode(salt_b64, validate=True)
        expected = base64.b64decode(expected_b64, validate=True)
        if len(salt) < 8 or len(expected) < 16:
            return False
        actual = hashlib.scrypt(
            plain_password.encode("utf-8"),
            salt=salt,
            n=n_val,
            r=r_val,
            p=p_val,
            dklen=len(expected),
        )
    except (ValueError, TypeError, binascii.Error):
        return False
    return hmac.compare_digest(actual, expected)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(token_part: str) -> bytes:
    padding = "=" * (-len(token_part) % 4)
    return base64.urlsafe_b64decode(token_part + padding)


def create_access_token(
    subject: str,
    claims: Dict[str, Any],
    secret_key: str,
    expire_minutes: int = 60,
    is_production: bool = False,
) -> str:
    """Create a signed HS256 JWT without exposing secrets in code or logs."""
    key = validate_jwt_secret_for_env(secret_key, is_production).encode("utf-8")
    header = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
    now = int(time.time())
    payload_data = {**claims, "sub": subject, "iat": now, "exp": now + expire_minutes * 60}
    payload = _b64url(json.dumps(payload_data, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header}.{payload}".encode("ascii")
    sig = _b64url(hmac.new(key, signing_input, hashlib.sha256).digest())
    return f"{header}.{payload}.{sig}"


def decode_access_token(
    token: str,
    secret_key: str,
    is_production: bool = False,
) -> Optional[Dict[str, Any]]:
    """Verify algorithm, signature, structure, and expiration of an HS256 JWT."""
    if not token or len(token) > 4096:
        return None
    key = validate_jwt_secret_for_env(secret_key, is_production).encode("utf-8")
    parts = token.split(".")
    if len(parts) != 3:
        return None
    header_b64, payload_b64, sig_b64 = parts
    try:
        header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
        if not isinstance(header, dict) or header.get("alg") != "HS256":
            return None
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        expected_sig = _b64url(hmac.new(key, signing_input, hashlib.sha256).digest())
        if not hmac.compare_digest(sig_b64, expected_sig):
            return None
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        if not isinstance(payload, dict):
            return None
        exp = int(payload.get("exp", 0))
    except (ValueError, TypeError, UnicodeDecodeError, binascii.Error, json.JSONDecodeError):
        return None
    if exp < int(time.time()):
        return None
    return payload
