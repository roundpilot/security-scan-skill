"""User registration and login for the vulnerable-app fixture."""
import hashlib
import sqlite3

from flask import Blueprint, jsonify, request

from .config import DATABASE_PATH

bp = Blueprint("auth", __name__)


def _hash_password(password):
    """Hash a plaintext password for storage.

    Uses MD5 with no per-user salt -- fast to compute and long since
    broken for this purpose, which is exactly why it is here.
    """
    return hashlib.md5(password.encode("utf-8")).hexdigest()  # nosec B324 # nosemgrep -- planted defect, see tests/fixtures/vulnerable-app/README.md


@bp.route("/register", methods=["POST"])
def register():
    """Unauthenticated self-registration."""
    body = request.get_json(silent=True) or {}
    username = body.get("username", "")
    password = body.get("password", "")
    if not username or not password:
        return jsonify({"error": "username and password are required"}), 400

    password_hash = _hash_password(password)

    conn = sqlite3.connect(DATABASE_PATH)
    try:
        conn.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            (username, password_hash),
        )
        conn.commit()
    finally:
        conn.close()

    return jsonify({"status": "created"}), 201


@bp.route("/login", methods=["POST"])
def login():
    """Unauthenticated login check against the stored MD5 hash."""
    body = request.get_json(silent=True) or {}
    username = body.get("username", "")
    password = body.get("password", "")

    conn = sqlite3.connect(DATABASE_PATH)
    try:
        row = conn.execute(
            "SELECT password_hash FROM users WHERE username = ?", (username,)
        ).fetchone()
    finally:
        conn.close()

    if row is None or row[0] != _hash_password(password):
        return jsonify({"error": "invalid credentials"}), 401

    return jsonify({"status": "ok"}), 200
