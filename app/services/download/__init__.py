"""Secure file download, decryption, and integrity verification package."""

from app.services.download.authorization_service import authorize_file_download
from app.services.download.download_service import retrieve_and_decrypt_file
from app.services.download.exceptions import (
    AuthenticationTagError,
    DownloadAuthorizationError,
    DownloadDecryptionError,
    EncryptedFileNotFoundError,
    FileKeyUnavailableError,
    IntegrityVerificationError,
)

__all__ = [
    "authorize_file_download",
    "retrieve_and_decrypt_file",
    "DownloadAuthorizationError",
    "EncryptedFileNotFoundError",
    "FileKeyUnavailableError",
    "DownloadDecryptionError",
    "AuthenticationTagError",
    "IntegrityVerificationError",
]
