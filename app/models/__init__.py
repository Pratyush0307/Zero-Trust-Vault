"""Database models package.

All SQLAlchemy models are imported here so Flask-Migrate / Alembic can
automatically detect every table during migration generation.
"""

from app.models.audit_checkpoint import AuditCheckpoint
from app.models.audit_log import AuditLog
from app.models.external_share_link import ExternalShareLink
from app.models.file import File
from app.models.file_key import FileKey
from app.models.file_permission import FilePermission
from app.models.login_attempt import LoginAttempt
from app.models.security_event import SecurityEvent
from app.models.user import User

__all__ = [
    "User",
    "File",
    "FilePermission",
    "FileKey",
    "AuditLog",
    "AuditCheckpoint",
    "ExternalShareLink",
    "LoginAttempt",
    "SecurityEvent",
]
