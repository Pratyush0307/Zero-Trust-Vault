"""Flask application factory."""

import os
from pathlib import Path
from flask import Flask, render_template

from app.config import CONFIG_MAP
from app.extensions import csrf, db, limiter, migrate
from app.security.session import configure_login_manager


def create_app(config_name: str | None = None) -> Flask:
    """Create and configure the Flask application instance."""
    app = Flask(__name__, instance_relative_config=True)

    env_name = config_name or os.getenv("FLASK_ENV", "development")
    config_cls = CONFIG_MAP.get(env_name, CONFIG_MAP["development"])
    app.config.from_object(config_cls)

    # Ensure runtime directories exist
    Path(app.instance_path).mkdir(parents=True, exist_ok=True)
    Path(app.config["STORAGE_DIR"]).mkdir(parents=True, exist_ok=True)

    # Initialize Flask extensions
    db.init_app(app)
    migrate.init_app(app, db)
    configure_login_manager(app)
    csrf.init_app(app)
    limiter.init_app(app)

    # Import models so Alembic/Flask-Migrate registers metadata
    from app import models  # noqa: F401

    # Register blueprints
    from app.routes.main import main_bp
    from app.auth.routes import auth_bp
    from app.admin.routes import admin_bp
    from app.uploads.routes import uploads_bp
    from app.sharing.routes import sharing_bp
    from app.external_sharing.routes import external_sharing_bp

    app.register_blueprint(main_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(uploads_bp)
    app.register_blueprint(sharing_bp)
    app.register_blueprint(external_sharing_bp)

    # Error handlers
    @app.errorhandler(403)
    def forbidden(_error):
        return render_template("errors/403.html"), 403

    @app.errorhandler(404)
    def not_found(_error):
        return render_template("errors/404.html"), 404

    @app.errorhandler(413)
    def payload_too_large(_error):
        return render_template("errors/413.html"), 413

    @app.errorhandler(429)
    def rate_limited(_error):
        return render_template("errors/429.html"), 429

    @app.errorhandler(500)
    def internal_error(_error):
        return render_template("errors/500.html"), 500

    @app.after_request
    def apply_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; "
            "script-src 'self' https://cdn.jsdelivr.net; "
            "style-src 'self' https://cdn.jsdelivr.net; "
            "img-src 'self' data:; "
            "object-src 'none'; "
            "base-uri 'self'; "
            "frame-ancestors 'none'",
        )
        return response

    return app
