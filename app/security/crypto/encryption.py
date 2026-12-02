"""AES-256-GCM authenticated encryption and decryption primitives."""

import os
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.security.crypto.constants import (
    AES_KEY_SIZE_BYTES,
    GCM_NONCE_SIZE_BYTES,
    GCM_TAG_SIZE_BYTES,
)
from app.security.crypto.exceptions import (
    AuthenticationError,
    DecryptionError,
    EncryptionError,
    InvalidKeyError,
)


def generate_dek() -> bytes:
    """Generate a unique cryptographically secure 256-bit DEK."""
    return os.urandom(AES_KEY_SIZE_BYTES)


def generate_nonce() -> bytes:
    """Generate a unique cryptographically secure 96-bit GCM nonce."""
    return os.urandom(GCM_NONCE_SIZE_BYTES)


def _validate_key(key: bytes, label: str = "DEK") -> None:
    if not isinstance(key, (bytes, bytearray)) or len(key) != AES_KEY_SIZE_BYTES:
        raise InvalidKeyError(f"{label} must be exactly {AES_KEY_SIZE_BYTES} bytes.")


def _validate_nonce(nonce: bytes) -> None:
    if not isinstance(nonce, (bytes, bytearray)) or len(nonce) != GCM_NONCE_SIZE_BYTES:
        raise DecryptionError(f"Nonce must be exactly {GCM_NONCE_SIZE_BYTES} bytes.")


def encrypt_data(
    plaintext: bytes, dek: bytes, aad: bytes | None = None
) -> tuple[bytes, bytes]:
    """Encrypt arbitrary binary plaintext using AES-256-GCM.

    Returns (ciphertext_with_tag, nonce) where ciphertext_with_tag appends the
    16-byte GCM authentication tag to the ciphertext.
    """
    _validate_key(dek, "DEK")
    if not isinstance(plaintext, (bytes, bytearray)):
        raise EncryptionError("Plaintext must be bytes.")
    if aad is not None and not isinstance(aad, (bytes, bytearray)):
        raise EncryptionError("AAD must be bytes or None.")

    nonce = generate_nonce()
    try:
        ciphertext = AESGCM(bytes(dek)).encrypt(nonce, bytes(plaintext), aad)
    except Exception as exc:
        raise EncryptionError("AES-256-GCM encryption failed.") from exc
    return ciphertext, nonce


def decrypt_data(
    ciphertext: bytes, dek: bytes, nonce: bytes, aad: bytes | None = None
) -> bytes:
    """Decrypt and authenticate AES-256-GCM ciphertext.

    Raises AuthenticationError if the key, nonce, ciphertext, tag, or AAD is invalid.
    """
    _validate_key(dek, "DEK")
    _validate_nonce(nonce)
    if not isinstance(ciphertext, (bytes, bytearray)) or len(ciphertext) < GCM_TAG_SIZE_BYTES:
        raise DecryptionError("Ciphertext is missing or malformed.")
    if aad is not None and not isinstance(aad, (bytes, bytearray)):
        raise DecryptionError("AAD must be bytes or None.")

    try:
        return AESGCM(bytes(dek)).decrypt(bytes(nonce), bytes(ciphertext), aad)
    except InvalidTag as exc:
        raise AuthenticationError(
            "AES-256-GCM authentication tag verification failed."
        ) from exc
    except Exception as exc:
        raise DecryptionError("AES-256-GCM decryption failed.") from exc


def split_ciphertext_and_tag(ciphertext_with_tag: bytes) -> tuple[bytes, bytes]:
    """Split AESGCM output into (ciphertext_body, 16_byte_auth_tag)."""
    if len(ciphertext_with_tag) < GCM_TAG_SIZE_BYTES:
        raise DecryptionError("Ciphertext shorter than GCM tag length.")
    return (
        ciphertext_with_tag[:-GCM_TAG_SIZE_BYTES],
        ciphertext_with_tag[-GCM_TAG_SIZE_BYTES:],
    )


def combine_ciphertext_and_tag(ciphertext_body: bytes, tag: bytes) -> bytes:
    """Combine ciphertext_body and 16-byte auth tag for AESGCM decryption."""
    if len(tag) != GCM_TAG_SIZE_BYTES:
        raise DecryptionError("Authentication tag must be 16 bytes.")
    return ciphertext_body + tag
