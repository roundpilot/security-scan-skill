#!/usr/bin/env python3
"""SHA-256 of file bytes with CRLF and lone CR normalised to LF.

This is the only correct way to produce cited_file_hashes: a model cannot compute SHA-256 reliably.

Usage:
    file_hash.py <repo-root> <path> [<path>...]
        Print one line per path: <path> TAB <sha256>. Exit 2 if a path is missing or outside the root.

    file_hash.py --commit <40-hex-commit> <repo-root> <path> [<path>...]
        The same, hashing each path as it is in that commit (git cat-file blob), for a file that may be gone at HEAD.
        Exit 2 if the commit is not 40 lowercase hex or a path is not in it.

    file_hash.py --compare <prior-findings.json> <repo-root>
        Print the id of each prior finding whose cited files changed or lack hashes.
        Exit 2 on an unreadable or invalid prior document, or a missing repo root.
"""
from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
import subprocess
import sys

_FINDING_ID = re.compile(r"[0-9a-f]{16}(-[0-9]+)?")
_COMMIT = re.compile(r"[0-9a-f]{40}")


def normalised_sha256(data: bytes) -> str:
    """Return sha256 hex of data with CRLF and then lone CR normalised to LF."""
    return hashlib.sha256(data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")).hexdigest()


def _real_under(repo_root: str, rel: str) -> str | None:
    """Return the real path of rel if it lies under repo_root, else None."""
    # drive and UNC forms are refused before realpath, which can open a UNC host
    if os.path.isabs(rel) or os.path.splitdrive(rel)[0]:
        return None
    root = os.path.realpath(repo_root)
    full = os.path.realpath(os.path.join(root, rel))
    try:
        return full if os.path.commonpath([root, full]) == root else None
    except ValueError:  # different drives
        return None


def git_blob(repo_root: str, commit: str, rel: str) -> bytes:
    """Return the bytes of rel (relative to repo_root) at commit; a bad commit, a missing path or a git failure raises OSError."""
    # the 40-hex check keeps a value like --output=x out of the command
    if not isinstance(commit, str) or not _COMMIT.fullmatch(commit):
        raise FileNotFoundError("commit is not 40 lowercase hex: %r" % (commit,))
    rel = rel.replace(chr(92), "/")
    norm = posixpath.normpath(rel) if rel else "."
    if os.path.isabs(rel) or os.path.splitdrive(rel)[0] or norm == "." or norm.split("/")[0] == "..":
        raise FileNotFoundError("no such file at commit: %s" % rel)
    try:
        proc = subprocess.run(
            ["git", "-C", repo_root, "-c", "core.fsmonitor=false", "--no-optional-locks", "cat-file",
             "blob", "%s:./%s" % (commit, rel)], capture_output=True)
    except ValueError as exc:  # a NUL in an argument
        raise FileNotFoundError("no such file at commit: %s" % rel) from exc
    if proc.returncode != 0:
        raise FileNotFoundError("no such file at commit %s: %s" % (commit[:8], rel))
    return proc.stdout


def hash_files(repo_root: str, paths: list[str], commit: str | None = None) -> list[tuple[str, str]]:
    """Return (path, sha256) per path in input order, from commit's blobs if given; the first missing or outside path raises."""
    out = []
    for p in paths:
        if commit is not None:
            out.append((p, normalised_sha256(git_blob(repo_root, commit, p))))
            continue
        full = _real_under(repo_root, p)
        if full is None or not os.path.isfile(full):
            raise FileNotFoundError("no such file: %s" % p)
        with open(full, "rb") as fh:
            out.append((p, normalised_sha256(fh.read())))
    return out


def _unchanged(finding: dict, repo_root: str) -> bool:
    cited = finding.get("cited_file_hashes")
    # no usable hash evidence counts as changed, so a skip can only fail safe
    if not isinstance(cited, list) or not cited:
        return False
    hashed = set()
    commit = finding.get("commit")
    for entry in cited:
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
            return False
        try:
            _, now = hash_files(repo_root, [entry["path"]], commit)[0]
        except (OSError, ValueError):
            return False
        if now != entry.get("sha256"):
            return False
        hashed.add(entry["path"])
    # every file the finding cites must have been hashed, or it cannot be shown unchanged
    also_seen = finding.get("also_seen_at") or []
    if not isinstance(also_seen, list):
        return False
    refs = [finding.get("file"), finding.get("source_ref"), finding.get("sink_ref")] + also_seen
    return all(ref is None or str(ref).rsplit(":", 1)[0] in hashed for ref in refs)


def changed_findings(prior_doc: dict, repo_root: str) -> list[str]:
    """Return ids of prior findings not provably unchanged; expects a document that passed _load_prior."""
    return [f["id"] for f in prior_doc["findings"] if not _unchanged(f, repo_root)]


def _load_prior(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)
    findings = doc.get("findings") if isinstance(doc, dict) else None
    ok = isinstance(findings, list) and all(
        isinstance(f, dict) and isinstance(f.get("id"), str) and _FINDING_ID.fullmatch(f["id"])
        for f in findings)
    if not ok:
        raise ValueError("no findings list of objects with valid ids")
    return doc


def _print_usage():
    print("usage: file_hash.py [--commit <sha>] <repo-root> <path> [<path>...]", file=sys.stderr)
    print("       file_hash.py --compare <prior-findings.json> <repo-root>", file=sys.stderr)


def main(argv):
    # a narrow stdout (cp1252 on a Windows pipe) cannot carry arbitrary paths
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if len(argv) >= 2 and argv[1] == "--compare":
        if len(argv) != 4:
            _print_usage()
            return 2
        if not os.path.isdir(argv[3]):
            print("file_hash: no such repo root: %s" % argv[3], file=sys.stderr)
            return 2
        # deeply nested JSON raises RecursionError, so it is caught with the rest
        try:
            prior = _load_prior(argv[2])
        except (OSError, ValueError, RecursionError) as exc:
            print("file_hash: bad prior document %s: %s" % (argv[2], exc), file=sys.stderr)
            return 2
        sys.stdout.write("".join(changed_id + "\n" for changed_id in changed_findings(prior, argv[3])))
        return 0
    commit = None
    if len(argv) >= 2 and argv[1] == "--commit":
        if len(argv) < 5:
            _print_usage()
            return 2
        commit, argv = argv[2], argv[:1] + argv[3:]
    if len(argv) < 3:
        _print_usage()
        return 2
    try:
        rows = hash_files(argv[1], argv[2:], commit)
    except (OSError, ValueError) as exc:
        print("file_hash: %s" % exc, file=sys.stderr)
        return 2
    sys.stdout.write("".join("%s\t%s\n" % row for row in rows))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
