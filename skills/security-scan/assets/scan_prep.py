#!/usr/bin/env python3
"""Do the git work up front and write scan-prep.json for the orchestrator and the scan agents.

Usage:
    scan_prep.py <target> --out <work_dir>
        Write <work_dir>/scan-prep.json. Exit 2 on a usage error, 3 when the target's git config
        could run commands (stdout: one "<scope> <key>" line each, nothing written).
"""
from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from file_hash import normalised_sha256  # noqa: E402

LOCKFILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "Cargo.lock", "poetry.lock",
             "go.sum", "composer.lock", "Gemfile.lock"}
BUNDLES = ("*.min.js", "*.min.css", "*.bundle.js")
_DANGER = re.compile(r"core\.fsmonitor|core\.pager|diff\.external|gpg\.program|filter\..+|"
                     r"diff\..+\.(?:textconv|command)|gpg\..+\.program|hook\..+", re.I)
_EXT = {
    "doc": {".md", ".rst", ".txt", ".adoc"},
    "stylesheet": {".css", ".scss", ".sass", ".less"},
    "template": {".html", ".htm", ".jinja", ".j2", ".ejs", ".hbs", ".erb", ".tmpl", ".jsp"},
    "config": {".json", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".env", ".properties", ".xml"},
    "script": {".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd"},
}
_TEST_DIRS = {"test", "tests", "__tests__", "spec", "specs"}


class GitConfigDanger(Exception):
    """Carries the offending (scope, key) pairs."""


def canonical_path(target: str) -> str:
    return os.path.realpath(target).replace(chr(92), "/")


def slug_for(canon: str) -> str:
    base = re.sub(r"[^a-z0-9]", "-", os.path.basename(canon.rstrip("/")).lower())
    return "%s-%s" % (base, hashlib.sha256(canon.encode()).hexdigest()[:8])


def _git(target, *args):
    cmd = ["git", "-C", target, "-c", "core.fsmonitor=false", "--no-optional-locks"] + list(args)
    return subprocess.run(cmd, capture_output=True, stdin=subprocess.DEVNULL)


def _lines(proc, sep=b"\n"):
    return [p.decode("utf-8", "replace") for p in proc.stdout.split(sep) if p] if proc.returncode == 0 else []


def git_danger(target: str) -> list:
    """Return (scope, key) for each local or worktree config entry that makes git run commands."""
    out = []
    for line in _lines(_git(target, "config", "--list", "--show-scope")):
        scope, _, rest = line.partition("\t")
        key = rest.partition("=")[0]
        if scope in ("local", "worktree") and _DANGER.fullmatch(key):
            out.append((scope, key))
    return out


def classify(path: str, head: bytes) -> str:
    if b"\0" in head:
        return "binary"
    p = path.lower()
    name = os.path.basename(p)
    ext = os.path.splitext(name)[1]
    if (p.startswith((".github/workflows/", ".circleci/")) or name in ("jenkinsfile", ".gitlab-ci.yml")
            or name.startswith(("dockerfile", "docker-compose")) or ext == ".tf"):
        return "ci-iac"
    if (_TEST_DIRS & set(p.split("/")[:-1]) or fnmatch.fnmatch(name, "test_*")
            or fnmatch.fnmatch(name, "*_test.*") or fnmatch.fnmatch(name, "*.test.*")
            or fnmatch.fnmatch(name, "*.spec.*")):
        return "test"
    for cls in ("doc", "stylesheet", "template", "config", "script"):
        if ext in _EXT[cls] or (cls == "config" and name.startswith(".env")):
            return cls
    return "code"


def _list_paths(target: str, is_git: bool):
    """Return (scoped paths, ignored-but-tracked paths)."""
    if is_git:
        listed = _lines(_git(target, "ls-files", "-z", "--cached", "--others", "--exclude-standard"), b"\0")
        ignored = _lines(_git(target, "ls-files", "-z", "--cached", "--ignored", "--exclude-standard"), b"\0")
        # tracked files stay in scope even when an ignore pattern matches them
        return sorted(set(listed)), sorted(ignored)
    found = []
    for dirpath, dirs, names in os.walk(target):
        dirs[:] = [d for d in dirs if d != ".git"]
        rel = os.path.relpath(dirpath, target).replace(os.sep, "/")
        found += [n if rel == "." else rel + "/" + n for n in names]
    return sorted(found), []


def _is_git(target: str) -> bool:
    proc = _git(target, "rev-parse", "--is-inside-work-tree")
    return proc.returncode == 0 and proc.stdout.strip() == b"true"


def _git_state(target: str):
    head = _git(target, "rev-parse", "HEAD")
    commit = head.stdout.decode().strip() if head.returncode == 0 else None
    prefix = _git(target, "rev-parse", "--show-prefix").stdout.decode("utf-8", "replace").strip()
    status = _lines(_git(target, "status", "--porcelain", "--ignore-submodules=dirty", "--", "."))
    # the target's own security-scan output folder never counts as a change
    dirty = any(not s[3:].lstrip('"').startswith(prefix + "security-scan/") for s in status)
    return commit, dirty


def _read(full: str) -> bytes:
    with open(full, "rb") as fh:
        return fh.read()


def _inside(root: str, full: str) -> bool:
    try:
        return os.path.commonpath([root, os.path.realpath(full)]) == root
    except ValueError:  # different drives
        return False


def _scope(target: str, is_git: bool) -> dict:
    paths, ignored = _list_paths(target, is_git)
    lockfiles = [p for p in paths if p.rsplit("/", 1)[-1] in LOCKFILES]
    bundles = [p for p in paths if any(fnmatch.fnmatch(p.rsplit("/", 1)[-1], b) for b in BUNDLES)]
    skip = set(lockfiles) | set(bundles)
    root = os.path.realpath(target)
    files, links, unreadable = [], [], []
    for rel in paths:
        full = os.path.join(target, rel)
        if rel in skip or not os.path.isfile(full):
            continue
        if not _inside(root, full):
            links.append(rel)
            continue
        try:
            data = _read(full)
        except OSError:
            unreadable.append(rel)
            continue
        cls = classify(rel, data[:8192])
        n = 0 if cls == "binary" else data.count(b"\n") + (1 if data and not data.endswith(b"\n") else 0)
        files.append({"path": rel, "class": cls, "lines": n, "sha256": normalised_sha256(data)})
    return {"files": files, "ignored_tracked": ignored, "lockfiles": lockfiles, "excluded_bundles": bundles,
            "skipped_links": links, "unreadable": unreadable}


def build(target: str) -> dict:
    danger = git_danger(target)
    if danger:
        raise GitConfigDanger(danger)
    is_git = _is_git(target)
    commit, dirty = _git_state(target) if is_git else (None, True)
    canon = canonical_path(target)
    doc = {"target_path": canon, "repo_slug": slug_for(canon), "git": is_git, "commit": commit, "dirty": dirty}
    doc.update(_scope(target, is_git))
    doc.update({"history_leads": [], "lens_starts": {}})
    return doc


def main(argv):
    if len(argv) != 4 or argv[2] != "--out" or not os.path.isdir(argv[1]):
        print("usage: scan_prep.py <target> --out <work_dir>", file=sys.stderr)
        return 2
    try:
        doc = build(argv[1])
    except GitConfigDanger as exc:
        print("".join("%s %s\n" % pair for pair in exc.args[0]), end="")
        return 3
    os.makedirs(argv[3], exist_ok=True)
    with open(os.path.join(argv[3], "scan-prep.json"), "w", encoding="utf-8", newline="\n") as fh:
        json.dump(doc, fh, indent=2)
        fh.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
