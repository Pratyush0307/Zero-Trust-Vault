import os
from datetime import timedelta
from pathlib import Path
from urllib.parse import quote_plus
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


def _build_mysql_uri() -> str:
    """Build SQLAlchemy MySQL+PyMySQL URI from environment variables."""
    host = os.getenv("DB_HOST", "127.0.0.1")
    port = os.getenv("DB_PORT", "3306")
    name = os.getenv("DB_NAME", "secure_file_sharing")
    user = quote_plus(os.getenv("DB_USER", "sfs_app_user"))
    password = quote_plus(os.getenv("DB_PASSWORD", ""))
    return f"mysql+pymysql://{user}:{password}@{host}:{port}/{name}?charset=utf8mb4"


class Config:
    """Base configuration shared across environments."""

    SECRET_KEY = os.getenv("FLASK_SECRET_KEY") or os.getenv("SECRET_KEY") or os.urandom(32)
    SQLALCHEMY_DATABASE_URI = os.getenv("DATABASE_URL") or _build_mysql_uri()
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {
        "pool_pre_ping": True,
        "pool_recycle": 300,
    }

    # Secure session defaults
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.getenv("SESSION_COOKIE_SECURE", "false").lower() == "true"
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=30)

    # Argon2id password hashing defaults
    PASSWORD_HASH_TIME_COST = int(os.getenv("PASSWORD_HASH_TIME_COST", "3"))
    PASSWORD_HASH_MEMORY_COST = int(os.getenv("PASSWORD_HASH_MEMORY_COST", "65536"))
    PASSWORD_HASH_PARALLELISM = int(os.getenv("PASSWORD_HASH_PARALLELISM", "2"))

    # Login lockout & rate limiting defaults
    MAX_FAILED_LOGIN_ATTEMPTS = int(os.getenv("MAX_FAILED_LOGIN_ATTEMPTS", "5"))
    LOGIN_LOCKOUT_MINUTES = int(os.getenv("LOGIN_LOCKOUT_MINUTES", "15"))
    LOGIN_RATE_LIMIT = os.getenv("LOGIN_RATE_LIMIT", "5 per minute")
    REGISTER_RATE_LIMIT = os.getenv("REGISTER_RATE_LIMIT", "3 per hour")

    # CSRF & Rate Limiting defaults
    WTF_CSRF_ENABLED = True
    RATELIMIT_STORAGE_URI = os.getenv("RATELIMIT_STORAGE_URI", "memory://")
    RATELIMIT_HEADERS_ENABLED = True

    # Storage & upload limits (always outside app/static)
    MAX_CONTENT_LENGTH = int(os.getenv("MAX_CONTENT_LENGTH", str(25 * 1024 * 1024)))
    PRIVATE_STORAGE_PATH = str(
        (
            BASE_DIR
            / os.getenv(
                "PRIVATE_STORAGE_PATH",
                os.getenv("STORAGE_DIR", "instance/encrypted_storage"),
            )
        ).resolve()
    )
    STORAGE_DIR = PRIVATE_STORAGE_PATH
    ALLOWED_FILE_EXTENSIONS = tuple(
        ext.strip().lower()
        for ext in os.getenv(
            "ALLOWED_FILE_EXTENSIONS", "pdf,txt,docx,xlsx,csv,png,jpg,jpeg"
        ).split(",")
        if ext.strip()
    )
    UPLOAD_RATE_LIMIT = os.getenv("UPLOAD_RATE_LIMIT", "10 per minute")

    # External sharing defaults
    EXTERNAL_SHARE_MAX_LIFETIME_HOURS = int(
        os.getenv("EXTERNAL_SHARE_MAX_LIFETIME_HOURS", "168")
    )
    EXTERNAL_SHARE_DEFAULT_LIFETIME_HOURS = int(
        os.getenv("EXTERNAL_SHARE_DEFAULT_LIFETIME_HOURS", "24")
    )
    EXTERNAL_SHARE_MAX_ACCESS_COUNT = int(
        os.getenv("EXTERNAL_SHARE_MAX_ACCESS_COUNT", "100")
    )
    EXTERNAL_SHARE_RATE_LIMIT = os.getenv("EXTERNAL_SHARE_RATE_LIMIT", "10 per minute")
    EXTERNAL_SHARE_PASSWORD_MAX_ATTEMPTS = int(
        os.getenv("EXTERNAL_SHARE_PASSWORD_MAX_ATTEMPTS", "5")
    )
    EXTERNAL_SHARE_OTP_ENABLED = (
        os.getenv("EXTERNAL_SHARE_OTP_ENABLED", "false").lower() == "true"
    )
    EXTERNAL_SHARE_OTP_EXPIRY_MINUTES = int(
        os.getenv("EXTERNAL_SHARE_OTP_EXPIRY_MINUTES", "5")
    )
    EXTERNAL_SHARE_OTP_MAX_ATTEMPTS = int(
        os.getenv("EXTERNAL_SHARE_OTP_MAX_ATTEMPTS", "5")
    )

    # Tamper-evident audit & checkpoint defaults
    AUDIT_CHECKPOINT_ENABLED = (
        os.getenv("AUDIT_CHECKPOINT_ENABLED", "true").lower() == "true"
    )
    AUDIT_CHECKPOINT_INTERVAL = int(os.getenv("AUDIT_CHECKPOINT_INTERVAL", "100"))
    AUDIT_CHECKPOINT_KEY_BASE64 = os.getenv("AUDIT_CHECKPOINT_KEY_BASE64", "")


class DevelopmentConfig(Config):
    DEBUG = True


class TestingConfig(Config):
    TESTING = True
    WTF_CSRF_ENABLED = True
    SQLALCHEMY_DATABASE_URI = os.getenv(
        "TEST_DATABASE_URL", "sqlite:///:memory:"
    )
    # Fast Argon2id parameters in unit tests only; production uses Config defaults
    PASSWORD_HASH_TIME_COST = 1
    PASSWORD_HASH_MEMORY_COST = 1024
    PASSWORD_HASH_PARALLELISM = 1
    LOGIN_RATE_LIMIT = "5 per minute"
    REGISTER_RATE_LIMIT = "3 per hour"


class ProductionConfig(Config):
    DEBUG = False
    SESSION_COOKIE_SECURE = True


CONFIG_MAP = {
    "development": DevelopmentConfig,
    "testing": TestingConfig,
    "production": ProductionConfig,
}
