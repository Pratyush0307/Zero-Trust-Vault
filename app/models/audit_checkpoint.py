"""AuditCheckpoint model for HMAC-SHA-256 anchored audit chain checkpoints."""

from app.extensions import db
from app.models._base import PKType, utc_now


class AuditCheckpoint(db.Model):
    """Independent HMAC-SHA-256 signed checkpoint for the audit hash chain."""

    __tablename__ = "audit_checkpoints"

    id = db.Column(PKType, primary_key=True, autoincrement=True)
    sequence_number = db.Column(PKType, nullable=False, index=True)
    last_event_hash = db.Column(db.String(64), nullable=False)
    checkpoint_version = db.Column(
        db.String(16), nullable=False, default="1", server_default="1"
    )
    signature = db.Column(db.String(64), nullable=False)
    created_at = db.Column(
        db.DateTime(timezone=True), nullable=False, default=utc_now, index=True
    )

    def __repr__(self) -> str:
        return (
            f"<AuditCheckpoint id={self.id} seq={self.sequence_number} "
            f"version={self.checkpoint_version!r}>"
        )
