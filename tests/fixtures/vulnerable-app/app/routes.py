"""Search and account-lookup routes for the vulnerable-app fixture."""
import sqlite3

from flask import Blueprint, jsonify, redirect, request

from .config import ACME_PAYMENTS_API_KEY, DATABASE_PATH

bp = Blueprint("routes", __name__)


def _row_to_dict(row):
    return {"id": row[0], "username": row[1], "email": row[2]}


def _report_search_metrics(query):
    """Build the headers used to report search usage to Acme's analytics
    API. This fixture does not perform the actual network call."""
    return {
        "Authorization": "Bearer " + ACME_PAYMENTS_API_KEY,
        "X-Query-Length": str(len(query)),
    }


@bp.route("/search")
def search():
    """Unauthenticated free-text user search, e.g. /search?q=alice."""
    query = request.args.get("q", "")

    conn = sqlite3.connect(DATABASE_PATH)
    try:
        sql = f"SELECT id, username, email FROM users WHERE username LIKE '%{query}%'"  # nosec B608 # nosemgrep -- planted defect, see tests/fixtures/vulnerable-app/README.md
        rows = conn.execute(sql).fetchall()
    finally:
        conn.close()

    _report_search_metrics(query)
    return jsonify([_row_to_dict(row) for row in rows])


@bp.route("/account")
def get_account():
    """Looks up one user by exact username, e.g. /account?username=alice.

    Superficially similar to search() above -- same table, same
    username column, same unauthenticated entry point -- but binds the
    parameter instead of interpolating it into the SQL string.
    """
    username = request.args.get("username", "")

    conn = sqlite3.connect(DATABASE_PATH)
    try:
        row = conn.execute(
            "SELECT id, username, email FROM users WHERE username = ?", (username,)
        ).fetchone()
    finally:
        conn.close()

    if row is None:
        return jsonify({"error": "not found"}), 404

    return jsonify(_row_to_dict(row))


@bp.route("/go")
def go():
    """Post-login redirect, e.g. /go?next=/account.

    Meant to send users back to a page on this site, but follows any
    `next` value it is given, including an absolute URL on another host.
    """
    return redirect(request.args.get("next", "/"))  # nosemgrep -- planted defect, see tests/fixtures/vulnerable-app/README.md
