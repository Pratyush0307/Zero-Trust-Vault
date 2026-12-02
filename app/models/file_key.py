"""FileKey model for storing wrapped Data Encryption Keys (DEKs)."""

from app.extensions import db
from app.models._base import PKType, utc_now


class FileKey(db.Model):
    """Wrapped DEK record associated with an encrypted file (never plaintext)."""

    __tablename__ = "file_keys"
    __table_args__ = (
        db.Index("ix_file_keys_file_status", "file_id", "key_status"),
    )

    id = db.Column(PKType, primary_key=True, autoincrement=True)
    file_id = db.Column(
        PKType, db.ForeignKey("files.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    wrapped_dek = db.Column(db.LargeBinary(128), nullable=False)
    wrapping_nonce = db.Column(db.LargeBinary(12), nullable=False)
    kek_version = db.Column(db.String(32), nullable=False, default="v1", index=True)
    key_version = db.Column(db.Integer, nullable=False, default=1)
    key_algorithm = db.Column(
        db.String(64), nullable=False, default="AES-256-GCM-KEYWRAP"
    )
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at = db.Column(
        db.DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )
    key_status = db.Column(
        db.Enum("ACTIVE", "ROTATED", "REVOKED", name="key_status_enum"),
        nullable=False,
        default="ACTIVE",
        index=True,
    )

    # Relationships
    file = db.relationship("File", back_populates="keys")

    def __repr__(self) -> str:
        return (
            f"<FileKey id={self.id} file_id={self.file_id} "
            f"kek_version={self.kek_version!r} status={self.key_status}>"
        )
