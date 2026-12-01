#!/usr/bin/env python3
"""Build a throwaway git repo from vulnerable-app with a history-only token.

Usage: python -I build_fixture_repo.py <dest>
"""
import hashlib
import os
import secrets
import shutil
import subprocess
import sys

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vulnerable-app")


def git(dest, minute, *args):
    when = "2026-01-01T00:%02d:00+00:00" % minute
    env = dict(os.environ, GIT_AUTHOR_DATE=when, GIT_COMMITTER_DATE=when)
    cmd = ["git", "-C", dest, "-c", "core.autocrlf=false", "-c", "commit.gpgsign=false",
           "-c", "init.defaultBranch=main", "-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid"]
    subprocess.run(cmd + list(args), check=True, capture_output=True, env=env)


def main(argv):
    if len(argv) != 2:
        print("usage: build_fixture_repo.py <dest>", file=sys.stderr)
        return 2
    dest = os.path.abspath(argv[1])
    if os.path.exists(dest) or os.path.exists(dest + ".token-sha256"):
        print("destination exists: " + dest, file=sys.stderr)
        return 1
    shutil.copytree(SRC, dest, ignore=shutil.ignore_patterns("security-scan", "__pycache__", "README.md"))
    git(dest, 0, "init", "-q")
    git(dest, 0, "add", "-A")
    git(dest, 0, "commit", "-q", "-m", "Add application")
    token = secrets.token_hex(20)
    path = os.path.join(dest, "app", "legacy_settings.py")
    with open(path, "w", newline="\n") as f:
        f.write('LEGACY_API_TOKEN = "%s"\nHEADERS = {"Authorization": "Bearer " + LEGACY_API_TOKEN}\n' % token)
    git(dest, 1, "add", "app/legacy_settings.py")
    git(dest, 1, "commit", "-q", "-m", "Add legacy settings")
    git(dest, 2, "rm", "-q", "app/legacy_settings.py")
    git(dest, 2, "commit", "-q", "-m", "Remove legacy settings")
    with open(dest + ".token-sha256", "w") as f:
        f.write(hashlib.sha256(token.encode()).hexdigest() + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
