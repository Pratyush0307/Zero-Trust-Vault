"""Application entry point."""

import os
from app import create_app

app = create_app(os.getenv("FLASK_ENV", "development"))

if __name__ == "__main__":
    host = os.getenv("FLASK_RUN_HOST", "127.0.0.1")
    port = int(os.getenv("FLASK_RUN_PORT", "5000"))
    debug_env = os.getenv("FLASK_DEBUG")
    if debug_env is not None:
        debug = debug_env.strip().lower() in {"1", "true", "yes"}
    else:
        debug = bool(app.config.get("DEBUG", False))

    # Never expose the interactive Werkzeug debugger when listening on LAN interfaces
    if host == "0.0.0.0":
        debug = False

    app.run(host=host, port=port, debug=debug)
