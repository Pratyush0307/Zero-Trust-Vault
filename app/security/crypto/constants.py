"""Cryptographic constants for AES-256-GCM envelope encryption and SHA-256."""

AES_KEY_SIZE_BYTES = 32       # 256-bit DEK / KEK
GCM_NONCE_SIZE_BYTES = 12     # 96-bit NIST-recommended GCM nonce
GCM_TAG_SIZE_BYTES = 16       # 128-bit GCM authentication tag
SHA256_HEX_LENGTH = 64        # 256-bit digest as lowercase hex
STREAM_CHUNK_SIZE = 65536     # 64 KiB streaming read chunk

ENCRYPTION_ALGORITHM = "AES-256-GCM"
KEY_WRAP_ALGORITHM = "AES-256-GCM-KEYWRAP"
