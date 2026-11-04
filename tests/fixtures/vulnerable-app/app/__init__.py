"""Vulnerable-app fixture.

A small, deliberately buggy Flask service used to exercise the
security-scan pipeline end-to-end against known, planted defects. Do not
deploy this anywhere real and do not copy patterns from it -- see
app/config.py, app/routes.py, app/files.py, app/exports.py, and app/auth.py
for what is wrong and why.
"""
from flask import Flask

from . import auth, exports, files, routes
from .config import SECRET_KEY


def create_app():
    """Application factory: builds and wires up the Flask app."""
    app = Flask(__name__)
    app.config["SECRET_KEY"] = SECRET_KEY

    app.register_blueprint(routes.bp)
    app.register_blueprint(files.bp)
    app.register_blueprint(exports.bp)
    app.register_blueprint(auth.bp)

    return app
