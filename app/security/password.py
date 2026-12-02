"""Argon2id password hashing and verification utilities."""

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from flask import current_app, has_app_context


def _get_hasher() -> PasswordHasher:
    """Build an Argon2id PasswordHasher from application configuration."""
    if has_app_context():
        time_cost = int(current_app.config.get("PASSWORD_HASH_TIME_COST", 3))
        memory_cost = int(current_app.config.get("PASSWORD_HASH_MEMORY_COST", 65536))
        parallelism = int(current_app.config.get("PASSWORD_HASH_PARALLELISM", 2))
    else:
        time_cost, memory_cost, parallelism = 3, 65536, 2

    return PasswordHasher(
        time_cost=time_cost,
        memory_cost=memory_cost,
        parallelism=parallelism,
        hash_len=32,
        salt_len=16,
        type=Type.ID,
    )


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id with a unique random salt."""
    if not isinstance(password, str) or not password:
        raise ValueError("Password must be a non-empty string.")
    return _get_hasher().hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a plaintext password against an Argon2id hash safely."""
    if not isinstance(password, str) or not isinstance(password_hash, str):
        return False
    if not password or not password_hash:
        return False
    try:
        return _get_hasher().verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(password_hash: str) -> bool:
    """Return True if the stored Argon2id hash parameters should be upgraded."""
    if not isinstance(password_hash, str) or not password_hash:
        return False
    try:
        return _get_hasher().check_needs_rehash(password_hash)
    except InvalidHashError:
        return False
