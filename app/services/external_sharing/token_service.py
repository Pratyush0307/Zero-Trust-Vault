"""Cryptographic random token generation and SHA-256 hashing for external links."""

import hashlib
import hmac
import re
import secrets

_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{32,128}$")


def generate_share_token() -> str:
    """Generate a 256-bit cryptographically random URL-safe token."""
    return secrets.token_urlsafe(32)


def is_valid_token_format(token: str | None) -> bool:
    """Validate URL-safe token characters and minimum entropy length."""
    return isinstance(token, str) and bool(_TOKEN_RE.match(token))


def hash_share_token(token: str) -> str:
    """Compute SHA-256 hex digest of a high-entropy random share token."""
    if not isinstance(token, str) or not token:
        raise ValueError("Share token must be a non-empty string.")
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def verify_share_token_hash(token: str, stored_hash: str) -> bool:
    """Verify a raw token against a stored SHA-256 digest in constant time."""
    if not is_valid_token_format(token) or not isinstance(stored_hash, str):
        return False
    return hmac.compare_digest(hash_share_token(token), stored_hash)
