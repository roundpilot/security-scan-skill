#!/usr/bin/env python3
"""SHA-256 of file bytes with CRLF and lone CR normalised to LF.

This is the only correct way to produce cited_file_hashes: a model cannot compute SHA-256 reliably.

Usage:
    file_hash.py <repo-root> <path> [<path>...]
        Print one line per path: <path> TAB <sha256>. Exit 2 if a path is missing.

    file_hash.py --compare <prior-findings.json> <repo-root>
        Print the id of each prior finding whose cited files changed or lack hashes.
        Exit 2 on an unreadable or invalid prior document, or a missing repo root.
"""
import hashlib
import json
import os
import sys


def normalised_sha256(data: bytes) -> str:
    """Return sha256 hex of data with CRLF and then lone CR normalised to LF."""
    return hashlib.sha256(data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")).hexdigest()


def hash_files(repo_root: str, paths: list[str]) -> list[tuple[str, str]]:
    """Return (path, sha256) per path in input order; FileNotFoundError names the first missing path."""
    out = []
    for p in paths:
        full = os.path.join(repo_root, p)
        if not os.path.isfile(full):
            raise FileNotFoundError("no such file: %s" % p)
        with open(full, "rb") as fh:
            out.append((p, normalised_sha256(fh.read())))
    return out


def _unchanged(finding: dict, repo_root: str) -> bool:
    cited = finding.get("cited_file_hashes")
    # no usable hash evidence counts as changed, so a skip can only fail safe
    if not isinstance(cited, list) or not cited:
        return False
    for entry in cited:
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
            return False
        try:
            _, now = hash_files(repo_root, [entry["path"]])[0]
        except OSError:
            return False
        if now != entry.get("sha256"):
            return False
    return True


def changed_findings(prior_doc: dict, repo_root: str) -> list[str]:
    """Return ids of prior findings whose cited files are not provably unchanged."""
    return [f["id"] for f in prior_doc["findings"] if not _unchanged(f, repo_root)]


def _load_prior(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)
    findings = doc.get("findings") if isinstance(doc, dict) else None
    ok = isinstance(findings, list) and all(
        isinstance(f, dict) and isinstance(f.get("id"), str) for f in findings)
    if not ok:
        raise ValueError("no findings list of objects with string ids")
    return doc


def _print_usage():
    print("usage: file_hash.py <repo-root> <path> [<path>...]", file=sys.stderr)
    print("       file_hash.py --compare <prior-findings.json> <repo-root>", file=sys.stderr)


def main(argv):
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
        for changed_id in changed_findings(prior, argv[3]):
            print(changed_id)
        return 0
    if len(argv) < 3:
        _print_usage()
        return 2
    try:
        rows = hash_files(argv[1], argv[2:])
    except OSError as exc:
        print("file_hash: %s" % exc, file=sys.stderr)
        return 2
    for path, digest in rows:
        print("%s\t%s" % (path, digest))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
