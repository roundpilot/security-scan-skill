"""Report-export endpoint for the vulnerable-app fixture."""
import os

from flask import Blueprint, abort, request, send_file

bp = Blueprint("exports", __name__)

EXPORT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "instance", "exports")


@bp.route("/export")
def export_report():
    """Unauthenticated report export, e.g. /export?name=q3.csv&fmt=csv.

    Serves a stored report, appends to that report's access log and reads
    the template for the requested format. The report and log paths never
    check that `name` stays inside EXPORT_DIR; the template path does.
    """
    name = request.args.get("name", "")
    fmt = request.args.get("fmt", "csv")

    src = os.path.join(EXPORT_DIR, name)
    response = send_file(src)  # nosemgrep -- planted defect, see tests/fixtures/vulnerable-app/README.md

    log = os.path.join(EXPORT_DIR, "logs", name + ".log")
    with open(log, "a", encoding="utf-8") as fh:  # nosemgrep -- planted defect, see tests/fixtures/vulnerable-app/README.md
        fh.write("exported\n")

    if os.path.basename(fmt) not in ("csv", "json"):
        abort(400)
    safe = os.path.join(EXPORT_DIR, "templates", os.path.basename(fmt) + ".tmpl")
    with open(safe, encoding="utf-8") as fh:  # sanitised sibling — must not be confirmed
        response.headers["X-Export-Template"] = fh.readline().strip()

    return response
