"""Main routes for landing page and health check (Phase 1)."""

from flask import Blueprint, jsonify, render_template

main_bp = Blueprint("main", __name__)


@main_bp.route("/", methods=["GET"])
def index():
    """Render the system landing page."""
    return render_template("index.html")


@main_bp.route("/health", methods=["GET"])
def health_check():
    """Confirm the Flask application is running."""
    return jsonify(
        {
            "status": "ok",
            "service": "zero-trust-secure-file-sharing",
            "phase": 1,
        }
    ), 200
