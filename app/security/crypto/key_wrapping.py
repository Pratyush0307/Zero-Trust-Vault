"""DEK wrapping and unwrapping using AES-256-GCM with the KEK."""

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.security.crypto.constants import AES_KEY_SIZE_BYTES, GCM_NONCE_SIZE_BYTES
from app.security.crypto.encryption import generate_nonce
from app.security.crypto.exceptions import (
    AuthenticationError,
    DecryptionError,
    EncryptionError,
    InvalidKeyError,
)


def wrap_dek(
    dek: bytes, kek: bytes, aad: bytes | None = None
) -> tuple[bytes, bytes]:
    """Wrap a 256-bit DEK using a 256-bit KEK via AES-256-GCM.

    Returns (wrapped_dek, wrapping_nonce).
    """
    if not isinstance(dek, (bytes, bytearray)) or len(dek) != AES_KEY_SIZE_BYTES:
        raise InvalidKeyError(f"DEK must be {AES_KEY_SIZE_BYTES} bytes.")
    if not isinstance(kek, (bytes, bytearray)) or len(kek) != AES_KEY_SIZE_BYTES:
        raise InvalidKeyError(f"KEK must be {AES_KEY_SIZE_BYTES} bytes.")
    if aad is not None and not isinstance(aad, (bytes, bytearray)):
        raise EncryptionError("Wrapping AAD must be bytes or None.")

    wrapping_nonce = generate_nonce()
    try:
        wrapped_dek = AESGCM(bytes(kek)).encrypt(wrapping_nonce, bytes(dek), aad)
    except Exception as exc:
        raise EncryptionError("DEK wrapping failed.") from exc
    return wrapped_dek, wrapping_nonce


def unwrap_dek(
    wrapped_dek: bytes, kek: bytes, nonce: bytes, aad: bytes | None = None
) -> bytes:
    """Unwrap and authenticate a wrapped DEK using the KEK and wrapping nonce."""
    if not isinstance(kek, (bytes, bytearray)) or len(kek) != AES_KEY_SIZE_BYTES:
        raise InvalidKeyError(f"KEK must be {AES_KEY_SIZE_BYTES} bytes.")
    if not isinstance(nonce, (bytes, bytearray)) or len(nonce) != GCM_NONCE_SIZE_BYTES:
        raise DecryptionError(f"Wrapping nonce must be {GCM_NONCE_SIZE_BYTES} bytes.")
    if not isinstance(wrapped_dek, (bytes, bytearray)) or len(wrapped_dek) < 16:
        raise DecryptionError("Wrapped DEK is missing or malformed.")

    try:
        dek = AESGCM(bytes(kek)).decrypt(bytes(nonce), bytes(wrapped_dek), aad)
    except InvalidTag as exc:
        raise AuthenticationError(
            "Wrapped DEK authentication failed."
        ) from exc
    except Exception as exc:
        raise DecryptionError("DEK unwrapping failed.") from exc

    if len(dek) != AES_KEY_SIZE_BYTES:
        raise InvalidKeyError("Unwrapped DEK has an invalid length.")
    return dek
