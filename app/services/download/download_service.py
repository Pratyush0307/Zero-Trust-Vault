"""Fail-closed encrypted file retrieval, DEK unwrap, AES-GCM decrypt, and SHA-256 check."""

from flask import current_app
from werkzeug.utils import secure_filename

from app.audit.service import record_auth_audit_event, record_security_event
from app.models.file import File
from app.models.file_key import FileKey
from app.security.crypto import (
    GCM_NONCE_SIZE_BYTES,
    AuthenticationError,
    CryptoError,
    EnvKEKProvider,
    IntegrityError,
    KeyManagementError,
    build_file_aad,
    build_wrapping_aad,
    combine_ciphertext_and_tag,
    decrypt_and_verify,
)
from app.services.download.exceptions import (
    AuthenticationTagError,
    DownloadDecryptionError,
    EncryptedFileNotFoundError,
    FileKeyUnavailableError,
    IntegrityVerificationError,
)
from app.storage.storage_manager import StorageError, resolve_safe_path


def retrieve_and_decrypt_file(
    *,
    file_rec: File,
    actor_user_id: int | None,
    external_link_id: int | None,
    ip_address: str | None,
    user_agent: str | None,
) -> tuple[bytes, str, str]:
    """Retrieve ciphertext, unwrap DEK, decrypt AES-256-GCM, and verify SHA-256.

    Returns (verified_plaintext, safe_download_filename, mime_type) ONLY after
    both AES-GCM authentication and SHA-256 integrity verification succeed.
    """
    record_auth_audit_event(
        user_id=actor_user_id,
        action="FILE_DOWNLOAD_AUTHORIZED",
        resource_type="FILE",
        resource_id=file_rec.file_uuid,
        ip_address=ip_address,
        user_agent=user_agent,
        details={"external_link_id": external_link_id},
    )

    storage_root = current_app.config["PRIVATE_STORAGE_PATH"]
    try:
        enc_path = resolve_safe_path(storage_root, file_rec.stored_filename)
    except StorageError as exc:
        record_auth_audit_event(
            user_id=actor_user_id,
            action="FILE_STORAGE_MISSING",
            resource_type="FILE",
            resource_id=file_rec.file_uuid,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"reason": "invalid_storage_path"},
        )
        raise EncryptedFileNotFoundError("Encrypted file is unavailable.", 404) from exc

    if not enc_path.exists() or not enc_path.is_file():
        record_auth_audit_event(
            user_id=actor_user_id,
            action="FILE_STORAGE_MISSING",
            resource_type="FILE",
            resource_id=file_rec.file_uuid,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"reason": "ciphertext_missing_on_disk"},
        )
        record_security_event(
            user_id=actor_user_id,
            event_type="FILE_STORAGE_MISSING",
            severity="HIGH",
            description="Encrypted ciphertext blob missing from private storage.",
            source_ip=ip_address,
            resource_type="FILE",
            resource_id=file_rec.file_uuid,
        )
        raise EncryptedFileNotFoundError("Encrypted file is unavailable.", 404)

    key_rec = FileKey.query.filter_by(
        file_id=file_rec.id, key_status="ACTIVE"
    ).first()
    if (
        key_rec is None
        or not key_rec.wrapped_dek
        or not key_rec.wrapping_nonce
        or len(key_rec.wrapping_nonce) != GCM_NONCE_SIZE_BYTES
    ):
        record_auth_audit_event(
            user_id=actor_user_id,
            action="FILE_KEY_UNAVAILABLE",
            resource_type="FILE",
            resource_id=file_rec.file_uuid,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"reason": "missing_or_invalid_file_key"},
        )
        record_security_event(
            user_id=actor_user_id,
            event_type="FILE_KEY_UNAVAILABLE",
            severity="HIGH",
            description="Active wrapped DEK record is missing or malformed.",
            source_ip=ip_address,
            resource_type="FILE",
            resource_id=file_rec.file_uuid,
        )
        raise FileKeyUnavailableError("File decryption key is unavailable.", 500)

    try:
        kek = EnvKEKProvider().get_kek(key_rec.kek_version)
    except KeyManagementError as exc:
        record_auth_audit_event(
            user_id=actor_user_id,
            action="FILE_KEY_UNAVAILABLE",
            resource_type="FILE",
            resource_id=file_rec.file_uuid,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"reason": "kek_version_unavailable"},
        )
        record_security_event(
            user_id=actor_user_id,
            event_type="FILE_KEY_UNAVAILABLE",
            severity="HIGH",
            description="Required KEK version is unavailable for decryption.",
            source_ip=ip_address,
            resource_type="FILE",
            resource_id=file_rec.file_uuid,
        )
        raise FileKeyUnavailableError("File decryption key is unavailable.", 500) from exc

    ciphertext_body = enc_path.read_bytes()
    combined_ciphertext = combine_ciphertext_and_tag(
        ciphertext_body, file_rec.authentication_tag
    )

    encryption_aad = build_file_aad(
        file_id=file_rec.file_uuid,
        owner_id=file_rec.owner_id,
        encryption_version=file_rec.encryption_version,
    )
    wrapping_aad = build_wrapping_aad(
        file_id=file_rec.file_uuid,
        kek_version=key_rec.kek_version,
        key_version=key_rec.key_version,
    )

    try:
        plaintext = decrypt_and_verify(
            ciphertext=combined_ciphertext,
            wrapped_dek=key_rec.wrapped_dek,
            encryption_nonce=file_rec.nonce,
            wrapping_nonce=key_rec.wrapping_nonce,
            expected_sha256=file_rec.original_sha256,
            kek=kek,
            encryption_aad=encryption_aad,
            wrapping_aad=wrapping_aad,
        )
    except AuthenticationError as exc:
        record_auth_audit_event(
            user_id=actor_user_id,
            action="FILE_AUTHENTICATION_TAG_FAILED",
            resource_type="FILE",
            resource_id=file_rec.file_uuid,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"external_link_id": external_link_id},
        )
        record_security_event(
            user_id=actor_user_id,
            event_type="FILE_AUTHENTICATION_TAG_FAILED",
            severity="CRITICAL",
            description="AES-256-GCM authentication tag or AAD verification failed.",
            source_ip=ip_address,
            resource_type="FILE",
            resource_id=file_rec.file_uuid,
        )
        raise AuthenticationTagError(
            "File authentication failed. Download aborted.", 500
        ) from exc
    except IntegrityError as exc:
        record_auth_audit_event(
            user_id=actor_user_id,
            action="FILE_INTEGRITY_VERIFICATION_FAILED",
            resource_type="FILE",
            resource_id=file_rec.file_uuid,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"external_link_id": external_link_id},
        )
        record_security_event(
            user_id=actor_user_id,
            event_type="FILE_INTEGRITY_VERIFICATION_FAILED",
            severity="CRITICAL",
            description="Decrypted plaintext SHA-256 did not match original digest.",
            source_ip=ip_address,
            resource_type="FILE",
            resource_id=file_rec.file_uuid,
        )
        raise IntegrityVerificationError(
            "File integrity verification failed. Download aborted.", 500
        ) from exc
    except CryptoError as exc:
        record_auth_audit_event(
            user_id=actor_user_id,
            action="FILE_DECRYPTION_FAILED",
            resource_type="FILE",
            resource_id=file_rec.file_uuid,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"error_type": type(exc).__name__},
        )
        record_security_event(
            user_id=actor_user_id,
            event_type="FILE_DECRYPTION_FAILED",
            severity="HIGH",
            description="Unexpected cryptographic failure during download.",
            source_ip=ip_address,
            resource_type="FILE",
            resource_id=file_rec.file_uuid,
        )
        raise DownloadDecryptionError("File decryption failed.", 500) from exc

    safe_name = secure_filename(file_rec.original_filename) or "download.bin"
    return plaintext, safe_name, file_rec.mime_type


def build_secure_download_response(
    *, plaintext: bytes, download_name: str, mime_type: str
):
    """Build an attachment response with strict anti-sniffing and no-cache headers."""
    import io
    from flask import make_response, send_file

    resp = make_response(
        send_file(
            io.BytesIO(plaintext),
            mimetype=mime_type or "application/octet-stream",
            as_attachment=True,
            download_name=download_name,
        )
    )
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Pragma"] = "no-cache"
    return resp
