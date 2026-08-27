"""File-download endpoint for the vulnerable-app fixture."""
import os

from flask import Blueprint, abort, request, send_file

bp = Blueprint("files", __name__)

UPLOAD_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "instance", "uploads")


@bp.route("/download")
def download():
    """Unauthenticated file download, e.g. /download?file=invoice.pdf.

    Intended to only ever serve files placed in UPLOAD_DIR, but never
    checks that the resolved path actually stays inside it.
    """
    filename = request.args.get("file")
    if not filename:
        abort(400)

    path = os.path.join(UPLOAD_DIR, filename)  # nosemgrep -- planted defect, see tests/fixtures/vulnerable-app/README.md

    if not os.path.isfile(path):
        abort(404)

    return send_file(path)
