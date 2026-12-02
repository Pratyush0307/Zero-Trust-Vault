"""Cryptographic engine public exports."""

from app.security.crypto.aad import build_file_aad, build_wrapping_aad
from app.security.crypto.constants import (
    AES_KEY_SIZE_BYTES,
    ENCRYPTION_ALGORITHM,
    GCM_NONCE_SIZE_BYTES,
    GCM_TAG_SIZE_BYTES,
    KEY_WRAP_ALGORITHM,
    SHA256_HEX_LENGTH,
    STREAM_CHUNK_SIZE,
)
from app.security.crypto.encryption import (
    combine_ciphertext_and_tag,
    decrypt_data,
    encrypt_data,
    generate_dek,
    generate_nonce,
    split_ciphertext_and_tag,
)
from app.security.crypto.exceptions import (
    AuthenticationError,
    CryptoError,
    DecryptionError,
    EncryptionError,
    IntegrityError,
    InvalidKeyError,
    KeyManagementError,
)
from app.security.crypto.integrity import (
    calculate_sha256,
    calculate_sha256_stream,
    is_valid_sha256_hex,
    verify_sha256,
)
from app.security.crypto.key_manager import (
    EnvKEKProvider,
    KEKProvider,
    decode_kek_base64,
    decrypt_and_verify,
    generate_kek_base64,
)
from app.security.crypto.key_wrapping import unwrap_dek, wrap_dek

__all__ = [
    "AES_KEY_SIZE_BYTES",
    "GCM_NONCE_SIZE_BYTES",
    "GCM_TAG_SIZE_BYTES",
    "SHA256_HEX_LENGTH",
    "STREAM_CHUNK_SIZE",
    "ENCRYPTION_ALGORITHM",
    "KEY_WRAP_ALGORITHM",
    "CryptoError",
    "InvalidKeyError",
    "EncryptionError",
    "DecryptionError",
    "AuthenticationError",
    "IntegrityError",
    "KeyManagementError",
    "build_file_aad",
    "build_wrapping_aad",
    "calculate_sha256",
    "calculate_sha256_stream",
    "is_valid_sha256_hex",
    "verify_sha256",
    "generate_dek",
    "generate_nonce",
    "encrypt_data",
    "decrypt_data",
    "split_ciphertext_and_tag",
    "combine_ciphertext_and_tag",
    "wrap_dek",
    "unwrap_dek",
    "KEKProvider",
    "EnvKEKProvider",
    "decode_kek_base64",
    "generate_kek_base64",
    "decrypt_and_verify",
]
