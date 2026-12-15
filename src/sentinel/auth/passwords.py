"""Argon2id password hashing and constant-time token verification."""

from __future__ import annotations

import hashlib
import hmac
import secrets

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

_PH = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)


def hash_password(password: str) -> str:
    return _PH.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return _PH.verify(password_hash, password)
    except VerifyMismatchError:
        return False


def hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def verify_token_hash(stored_hash: str, raw_token: str) -> bool:
    candidate = hash_token(raw_token)
    return hmac.compare_digest(stored_hash, candidate)


def generate_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)
