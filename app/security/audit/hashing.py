"""SHA-256 hash-chain primitives for audit records."""

import hashlib
import hmac


def compute_event_hash(canonical_json: str, previous_hash: str) -> str:
    """Compute SHA-256(previous_hash || newline || canonical_json)."""
    framed = f"{previous_hash}\n{canonical_json}".encode("utf-8")
    return hashlib.sha256(framed).hexdigest()


def verify_hash_equal(expected_hash: str, actual_hash: str) -> bool:
    """Constant-time comparison of two hexadecimal SHA-256 hashes."""
    if not isinstance(expected_hash, str) or not isinstance(actual_hash, str):
        return False
    return hmac.compare_digest(expected_hash.lower(), actual_hash.lower())
