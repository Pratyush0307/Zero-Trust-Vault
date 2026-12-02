"""Exceptions for secure file download, decryption, and integrity checks."""


class DownloadError(Exception):
    """Base exception for download workflow failures."""

    def __init__(self, message: str, status_code: int = 500):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


class DownloadAuthorizationError(DownloadError):
    """Raised when internal or external download authorization fails."""


class EncryptedFileNotFoundError(DownloadError):
    """Raised when the encrypted file record or ciphertext blob is missing."""


class FileKeyUnavailableError(DownloadError):
    """Raised when the wrapped DEK or required KEK version is unavailable."""


class DownloadDecryptionError(DownloadError):
    """Raised when decryption fails."""


class AuthenticationTagError(DownloadDecryptionError):
    """Raised when AES-256-GCM tag or AAD verification fails."""


class IntegrityVerificationError(DownloadDecryptionError):
    """Raised when recalculated SHA-256 does not match original_sha256."""
