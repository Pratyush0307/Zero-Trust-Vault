"""SHA-256 file integrity hashing and constant-time verification."""

import hashlib
import hmac
import re
from typing import BinaryIO

from app.security.crypto.constants import SHA256_HEX_LENGTH, STREAM_CHUNK_SIZE
from app.security.crypto.exceptions import IntegrityError

_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def calculate_sha256(data: bytes) -> str:
    """Calculate lowercase hexadecimal SHA-256 digest of bytes."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("Data must be bytes or bytearray.")
    return hashlib.sha256(data).hexdigest()


def calculate_sha256_stream(
    file_object: BinaryIO, chunk_size: int = STREAM_CHUNK_SIZE
) -> str:
    """Calculate SHA-256 digest of a binary stream without loading all into memory."""
    hasher = hashlib.sha256()
    while True:
        chunk = file_object.read(chunk_size)
        if not chunk:
            break
        hasher.update(chunk)
    return hasher.hexdigest()


def is_valid_sha256_hex(digest: str) -> bool:
    """Return True if digest is a valid 64-character hexadecimal SHA-256 string."""
    return (
        isinstance(digest, str)
        and len(digest) == SHA256_HEX_LENGTH
        and bool(_HEX_RE.match(digest))
    )


def verify_sha256(data: bytes, expected_hash: str) -> bool:
    """Verify SHA-256 digest of data using constant-time comparison."""
    if not is_valid_sha256_hex(expected_hash):
        raise IntegrityError("Expected SHA-256 digest format is invalid.")
    actual_hash = calculate_sha256(data)
    return hmac.compare_digest(actual_hash.lower(), expected_hash.lower())
