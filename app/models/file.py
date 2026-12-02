"""File metadata model for encrypted file storage."""

import uuid
from app.extensions import db
from app.models._base import PKType, utc_now


class File(db.Model):
    """Metadata and cryptographic parameters for an encrypted file."""

    __tablename__ = "files"

    id = db.Column(PKType, primary_key=True, autoincrement=True)
    file_uuid = db.Column(
        db.String(36),
        unique=True,
        nullable=False,
        default=lambda: str(uuid.uuid4()),
        index=True,
    )
    owner_id = db.Column(
        PKType, db.ForeignKey("users.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    original_filename = db.Column(db.String(255), nullable=False)
    stored_filename = db.Column(db.String(128), unique=True, nullable=False)
    file_extension = db.Column(db.String(32), nullable=True)
    mime_type = db.Column(db.String(127), nullable=False)
    file_size = db.Column(db.BigInteger, nullable=False)
    storage_path = db.Column(db.String(512), nullable=False)
    encryption_algorithm = db.Column(
        db.String(32), nullable=False, default="AES-256-GCM"
    )
    encryption_version = db.Column(db.Integer, nullable=False, default=1)
    nonce = db.Column(db.LargeBinary(12), nullable=False)
    authentication_tag = db.Column(db.LargeBinary(16), nullable=False)
    original_sha256 = db.Column(db.String(64), nullable=False, index=True)
    encryption_status = db.Column(
        db.Enum("PENDING", "ENCRYPTED", "FAILED", name="encryption_status_enum"),
        nullable=False,
        default="ENCRYPTED",
    )
    file_status = db.Column(
        db.Enum("ACTIVE", "DELETED", "QUARANTINED", name="file_status_enum"),
        nullable=False,
        default="ACTIVE",
        index=True,
    )
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at = db.Column(
        db.DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )

    # Relationships
    owner = db.relationship("User", foreign_keys=[owner_id], back_populates="owned_files")
    keys = db.relationship(
        "FileKey",
        back_populates="file",
        cascade="save-update, merge",
        lazy="dynamic",
    )
    permissions = db.relationship(
        "FilePermission",
        back_populates="file",
        cascade="save-update, merge",
        lazy="dynamic",
    )
    external_share_links = db.relationship(
        "ExternalShareLink",
        back_populates="file",
        cascade="save-update, merge",
        lazy="dynamic",
    )

    def __repr__(self) -> str:
        return f"<File id={self.id} uuid={self.file_uuid} owner_id={self.owner_id}>"
