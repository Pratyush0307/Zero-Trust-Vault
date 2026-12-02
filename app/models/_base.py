"""Shared SQLAlchemy base helpers for models."""

from datetime import datetime, timezone
from app.extensions import db

# BigInteger in MySQL 8; Integer in SQLite so autoincrement primary keys work in tests.
PKType = db.BigInteger().with_variant(db.Integer, "sqlite")


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)
