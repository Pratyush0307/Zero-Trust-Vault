"""Encrypted file upload orchestration service."""

from pathlib import Path
import uuid
from flask import current_app
from werkzeug.datastructures import FileStorage

from app.audit.service import record_auth_audit_event, record_security_event
from app.extensions import db
from app.models.file import File
from app.models.file_key import FileKey
from app.models.user import User
from app.security.crypto import (
    ENCRYPTION_ALGORITHM,
    KEY_WRAP_ALGORITHM,
    CryptoError,
    EnvKEKProvider,
    KeyManagementError,
    build_file_aad,
    build_wrapping_aad,
    calculate_sha256,
    encrypt_data,
    generate_dek,
    split_ciphertext_and_tag,
    wrap_dek,
)
from app.storage.storage_manager import (
    StorageError,
    cleanup_file,
    generate_storage_filename,
    promote_temp_blob,
    write_temp_blob,
)
from app.storage.validators import validate_upload


def encrypt_and_store_upload(
    *,
    file_storage: FileStorage | None,
    owner: User,
    ip_address: str | None,
    user_agent: str | None,
) -> tuple[bool, File | None, str | None]:
    """Validate, encrypt with AES-256-GCM, wrap DEK, and persist file + metadata."""
    record_auth_audit_event(
        user_id=owner.id,
        action="FILE_UPLOAD_INITIATED",
        resource_type="FILE",
        resource_id=None,
        ip_address=ip_address,
        user_agent=user_agent,
        details={"owner_id": owner.id},
    )

    ok, validated, validation_error = validate_upload(file_storage)
    if not ok or validated is None:
        record_auth_audit_event(
            user_id=owner.id,
            action="FILE_VALIDATION_REJECTED",
            resource_type="FILE",
            resource_id=None,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"reason": validation_error or "validation_failed"},
        )
        return False, None, validation_error

    file_uuid = str(uuid.uuid4())
    encryption_version = 1
    key_version = 1
    storage_root = current_app.config["PRIVATE_STORAGE_PATH"]
    stored_filename = generate_storage_filename()
    temp_path: Path | None = None
    final_path: Path | None = None

    try:
        kek_provider = EnvKEKProvider()
        kek_version = kek_provider.get_active_version()
        kek = kek_provider.get_kek(kek_version)

        dek = generate_dek()
        original_sha256 = calculate_sha256(validated.plaintext)

        file_aad = build_file_aad(
            file_id=file_uuid,
            owner_id=owner.id,
            encryption_version=encryption_version,
        )
        ct_with_tag, enc_nonce = encrypt_data(validated.plaintext, dek, aad=file_aad)
        ct_body, auth_tag = split_ciphertext_and_tag(ct_with_tag)

        wrap_aad = build_wrapping_aad(
            file_id=file_uuid,
            kek_version=kek_version,
            key_version=key_version,
        )
        wrapped_dek, wrap_nonce = wrap_dek(dek, kek, aad=wrap_aad)

        # Write ciphertext to temporary file inside private storage
        temp_path = write_temp_blob(storage_root, ct_body)

        file_record = File(
            file_uuid=file_uuid,
            owner_id=owner.id,
            original_filename=validated.display_filename,
            stored_filename=stored_filename,
            file_extension=validated.extension,
            mime_type=validated.mime_type,
            file_size=len(validated.plaintext),
            storage_path=stored_filename,  # Relative opaque identifier only
            encryption_algorithm=ENCRYPTION_ALGORITHM,
            encryption_version=encryption_version,
            nonce=enc_nonce,
            authentication_tag=auth_tag,
            original_sha256=original_sha256,
            encryption_status="ENCRYPTED",
            file_status="ACTIVE",
        )
        db.session.add(file_record)
        db.session.flush()

        key_record = FileKey(
            file_id=file_record.id,
            wrapped_dek=wrapped_dek,
            wrapping_nonce=wrap_nonce,
            kek_version=kek_version,
            key_version=key_version,
            key_algorithm=KEY_WRAP_ALGORITHM,
            key_status="ACTIVE",
        )
        db.session.add(key_record)

        # Promote temp file atomically before committing DB transaction
        final_path = promote_temp_blob(temp_path, storage_root, stored_filename)
        temp_path = None
        db.session.commit()

    except (CryptoError, StorageError, Exception) as exc:
        db.session.rollback()
        cleanup_file(temp_path)
        cleanup_file(final_path)

        current_app.logger.error(
            "Encrypted file upload failed (%s) for file_uuid=%s",
            type(exc).__name__,
            file_uuid,
        )
        record_auth_audit_event(
            user_id=owner.id,
            action="FILE_UPLOAD_FAILED",
            resource_type="FILE",
            resource_id=file_uuid,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"error_type": type(exc).__name__},
        )
        record_security_event(
            user_id=owner.id,
            event_type="STORAGE_FAILURE",
            severity="MEDIUM",
            description=f"Encrypted file upload failed ({type(exc).__name__}).",
            source_ip=ip_address,
            resource_type="FILE",
            resource_id=file_uuid,
        )
        if isinstance(exc, KeyManagementError):
            return False, None, "Encryption key configuration error. Please contact an administrator."
        return False, None, "File upload could not be completed. Please try again."

    record_auth_audit_event(
        user_id=owner.id,
        action="FILE_UPLOAD_SUCCEEDED",
        resource_type="FILE",
        resource_id=file_record.file_uuid,
        ip_address=ip_address,
        user_agent=user_agent,
        details={
            "file_size": file_record.file_size,
            "extension": file_record.file_extension,
        },
    )
    return True, file_record, None
