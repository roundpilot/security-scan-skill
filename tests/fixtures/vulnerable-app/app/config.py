"""Application configuration.

In a real deployment these values would be injected via environment
variables or a secrets manager (Vault/KMS/CI secrets). For this fixture
most of them are plain module-level constants -- including one that
should not be.
"""
import os

SECRET_KEY = os.environ.get("FLASK_SECRET_KEY", "dev-secret-change-me")

# Bearer key for Acme Payments' search-analytics reporting API, used by
# app/routes.py to attribute search volume back to this service. Rotate
# from the Acme dashboard if this ever needs to change.
ACME_PAYMENTS_API_KEY = "acme_live_4f9c2b8e1a6d4f0b9c3e7a2d5f8b1c4e9f2b8e1a"  # nosemgrep -- planted defect (fabricated value), see tests/fixtures/vulnerable-app/README.md

# Assumes a `users(id, username, email, password_hash)` table already
# exists at this path.
DATABASE_PATH = os.environ.get(
    "VULNAPP_DB_PATH",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "instance", "app.db"),
)
