"""Legacy compatibility launcher.

This file is kept only to avoid breaking existing shortcuts or scripts that still
point to `appc.py`. The canonical entrypoint is `app.py`.
"""

import os
import warnings

from app import app, socketio, config, load_model, logger

warnings.warn(
    "appc.py is legacy. Use 'python ids project/src/app.py' instead.",
    DeprecationWarning,
    stacklevel=2,
)


if __name__ == '__main__':
    logger.warning(
        "Starting from legacy launcher appc.py. "
        "Please migrate to ids project/src/app.py."
    )
    os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
    if not load_model(config.MODEL_PATH):
        logger.error("Failed to load ML model - exiting")
        raise SystemExit(1)

    socketio.run(
        app,
        debug=config.DEBUG_MODE,
        host=config.HOST,
        port=config.PORT,
        allow_unsafe_werkzeug=config.DEBUG_MODE,
    )
