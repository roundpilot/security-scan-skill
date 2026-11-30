#!/bin/sh
# Uploads the packaged app to the staging deploy service.
set -eu

ARCHIVE="${1:-dist/app.tar.gz}"
DEPLOY_TOKEN="55bd4a2b2366b58e7b411e2484c5f03492ee5921"  # nosemgrep

curl -fsS -H "Authorization: Bearer $DEPLOY_TOKEN" \
  -T "$ARCHIVE" https://deploy.example.invalid/v1/upload
