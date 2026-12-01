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


def git(dest, *args):
    cmd = ["git", "-C", dest, "-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid"]
    subprocess.run(cmd + list(args), check=True, capture_output=True)


def main(argv):
    if len(argv) != 2:
        print("usage: build_fixture_repo.py <dest>", file=sys.stderr)
        return 2
    dest = os.path.abspath(argv[1])
    if os.path.exists(dest) or os.path.exists(dest + ".token-sha256"):
        print("destination exists: " + dest, file=sys.stderr)
        return 1
    shutil.copytree(SRC, dest, ignore=shutil.ignore_patterns("security-scan", "__pycache__"))
    git(dest, "init", "-q")
    git(dest, "add", "-A")
    git(dest, "commit", "-q", "-m", "Add application")
    token = secrets.token_hex(20)
    path = os.path.join(dest, "app", "legacy_settings.py")
    with open(path, "w", newline="\n") as f:
        f.write('LEGACY_API_TOKEN = "%s"\n' % token)
    git(dest, "add", "app/legacy_settings.py")
    git(dest, "commit", "-q", "-m", "Add legacy settings")
    git(dest, "rm", "-q", "app/legacy_settings.py")
    git(dest, "commit", "-q", "-m", "Remove legacy settings")
    with open(dest + ".token-sha256", "w") as f:
        f.write(hashlib.sha256(token.encode()).hexdigest() + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
