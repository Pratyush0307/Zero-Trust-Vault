"""KEK management abstraction and high-level authenticated decryption workflow."""

from abc import ABC, abstractmethod
import base64
import binascii
import json
import os

from app.security.crypto.constants import AES_KEY_SIZE_BYTES
from app.security.crypto.encryption import decrypt_data
from app.security.crypto.exceptions import IntegrityError, KeyManagementError
from app.security.crypto.integrity import verify_sha256
from app.security.crypto.key_wrapping import unwrap_dek


class KEKProvider(ABC):
    """Abstract Key Encryption Key provider (replaceable with external KMS)."""

    @abstractmethod
    def get_active_version(self) -> str:
        """Return the active KEK version identifier."""

    @abstractmethod
    def get_kek(self, version: str | None = None) -> bytes:
        """Return the 32-byte KEK for the given version (or active version)."""


def decode_kek_base64(b64_value: str) -> bytes:
    """Strictly decode a Base64-encoded 256-bit KEK and validate its length."""
    if not isinstance(b64_value, str) or not b64_value.strip():
        raise KeyManagementError("KEK configuration is missing or empty.")
    try:
        raw = base64.b64decode(b64_value.strip(), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise KeyManagementError("KEK Base64 encoding is invalid.") from exc

    if len(raw) != AES_KEY_SIZE_BYTES:
        raise KeyManagementError(
            f"Decoded KEK must be exactly {AES_KEY_SIZE_BYTES} bytes."
        )
    return raw


class EnvKEKProvider(KEKProvider):
    """Development KEK provider backed by environment variables.

    Supports:
    - KEK_BASE64 (or APP_KEK_B64) + KEK_VERSION (default '1')
    - Optional historical versions via KEK_KEYS_JSON (e.g. '{"1":"...","2":"..."}')
    """

    def __init__(self) -> None:
        self._active_version = (
            os.getenv("KEK_VERSION") or os.getenv("APP_KEK_VERSION") or "1"
        ).strip()
        self._keys: dict[str, bytes] = {}

        history_json = os.getenv("KEK_KEYS_JSON")
        if history_json:
            try:
                parsed = json.loads(history_json)
            except json.JSONDecodeError as exc:
                raise KeyManagementError("KEK_KEYS_JSON is not valid JSON.") from exc
            if not isinstance(parsed, dict):
                raise KeyManagementError("KEK_KEYS_JSON must be a JSON object.")
            for ver, b64_key in parsed.items():
                self._keys[str(ver)] = decode_kek_base64(b64_key)

        active_b64 = os.getenv("KEK_BASE64") or os.getenv("APP_KEK_B64")
        if active_b64:
            self._keys[self._active_version] = decode_kek_base64(active_b64)

        if self._active_version not in self._keys:
            raise KeyManagementError(
                f"Active KEK version '{self._active_version}' is not configured."
            )

    def get_active_version(self) -> str:
        return self._active_version

    def get_kek(self, version: str | None = None) -> bytes:
        target = self._active_version if version is None else str(version).strip()
        if target not in self._keys:
            raise KeyManagementError(f"KEK version '{target}' is not available.")
        return self._keys[target]


def generate_kek_base64() -> str:
    """Development-only helper to generate a random 256-bit Base64-encoded KEK."""
    return base64.b64encode(os.urandom(AES_KEY_SIZE_BYTES)).decode("ascii")


def decrypt_and_verify(
    ciphertext: bytes,
    wrapped_dek: bytes,
    encryption_nonce: bytes,
    wrapping_nonce: bytes,
    expected_sha256: str,
    kek: bytes,
    encryption_aad: bytes | None = None,
    wrapping_aad: bytes | None = None,
) -> bytes:
    """Unwrap DEK, decrypt AES-256-GCM ciphertext, verify tag and SHA-256.

    Fails closed: returns plaintext only if both GCM tag and SHA-256 pass.
    """
    dek = unwrap_dek(wrapped_dek, kek, wrapping_nonce, aad=wrapping_aad)
    plaintext = decrypt_data(ciphertext, dek, encryption_nonce, aad=encryption_aad)

    if not verify_sha256(plaintext, expected_sha256):
        raise IntegrityError("SHA-256 integrity verification failed.")
    return plaintext
