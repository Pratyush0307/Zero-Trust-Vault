"""Optional Argon2id password protection for external sharing links."""

from app.security.password import hash_password, verify_password


def hash_link_password(password: str) -> str:
    """Validate and hash an optional external link password with Argon2id."""
    if not isinstance(password, str) or len(password) < 6:
        raise ValueError("Link password must be at least 6 characters.")
    return hash_password(password)


def verify_link_password(password: str | None, password_hash: str | None) -> bool:
    """Verify an external link password against its Argon2id hash."""
    if not password_hash:
        return True
    if not isinstance(password, str) or not password:
        return False
    return verify_password(password, password_hash)
