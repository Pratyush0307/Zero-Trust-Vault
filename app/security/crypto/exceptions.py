"""Custom cryptographic exceptions failing closed without leaking secrets."""


class CryptoError(Exception):
    """Base exception for all cryptographic engine errors."""


class InvalidKeyError(CryptoError):
    """Raised when a DEK or KEK is missing, malformed, or has an invalid length."""


class EncryptionError(CryptoError):
    """Raised when encryption or key wrapping fails."""


class DecryptionError(CryptoError):
    """Base exception for decryption failures."""


class AuthenticationError(DecryptionError):
    """Raised when AES-GCM tag or AAD verification fails."""


class IntegrityError(DecryptionError):
    """Raised when SHA-256 plaintext verification fails."""


class KeyManagementError(CryptoError):
    """Raised when KEK loading, decoding, or version lookup fails."""
