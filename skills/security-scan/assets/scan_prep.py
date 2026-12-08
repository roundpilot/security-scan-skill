#!/usr/bin/env python3
"""Do the git work up front and write scan-prep.json for the orchestrator and scripts, scope.json for the agents.

Usage:
    scan_prep.py <target> --out <work_dir>
        [--prior <findings.json>]
        Write <work_dir>/scan-prep.json and scope.json. Exit 2 on a usage error, 3 when the target's git config
        could run commands (stdout: one "<scope> <key>" line each, nothing written).
"""
from __future__ import annotations

import fnmatch
import hashlib
import itertools
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from file_hash import normalised_sha256  # noqa: E402
from redact import (_PEM_BEGIN, _PEM_BODY, _PEM_END, _PEM_ESCAPED, _PEM_LINE, _SHAPE,  # noqa: E402
                    _comment, _kind, literal_spans, mask_lines, value_lines)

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
_TEST_DIRS = {"test", "tests", "__tests__", "spec", "specs", "fixture", "fixtures", "mock", "mocks", "__mocks__",
              "example", "examples"}
OUTPUT_DIR = "security-scan/"  # the skill's own output folder in the target, never scanned or counted as a change
MAX_LEADS = 200
MAX_READS = 2000
_MAX_BLOB = 1 << 20
_HIST_PATHS = (".env*", "*.pem", "*.key", "id_rsa", "credentials*.json", "*settings*", "*config*",
               "*.yml", "*.yaml", "*.ini", "*.properties")
_CRED = re.compile(
    r"""[\w.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential)[\w.-]*"""
    r"""["']?\s*[:=]\s*(?P<v>(?:[bru]{1,2}|@)?(?:"(?P<d>(?:\\.|[^"\\])*)"|'(?P<s>(?:\\.|[^'\\])*)')"""
    r"""|`(?P<t>[^`]*)`|(?P<u>[^\s"'`,;#]*))""", re.I)
# a value that may start on the next line: YAML block scalars, an open bracket or a triple quote
_OPENERS = {"|", "|-", "|+", ">", ">-", ">+", "(", "[", "{", '"""', "'''"}
_TEMPLATE = re.compile(r"\$\{.*\}|\{\{.*\}\}")
_TEST_KEY = re.compile(r"sk_test_|AKIAIOSFODNN7EXAMPLE")
_PLACEHOLDER = re.compile(r"change_?me|x{4,}", re.I)
_LENSES = {
    "crypto": re.compile(r"import hashlib|from hashlib|hmac|Crypto\.|cryptography|javax\.crypto|MessageDigest"
                         r"|createCipher|createHash|OpenSSL|bcrypt"),
    "deserialization": re.compile(r"pickle\.loads?\b|yaml\.load\(|ObjectInputStream|\bunserialize\(|Marshal\.load"
                                  r"|BinaryFormatter|jsonpickle|readObject\("),
    "memory-safety": re.compile(r"\b(?:memcpy|memmove|strcpy|strcat|sprintf|gets|alloca|malloc)\s*\(|\bunsafe\b"),
    "ai-llm": re.compile(r"from openai import|import openai|anthropic|langchain|google\.generativeai|ollama"
                         r"|from transformers"),
}
_NATIVE = {".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".rs"}
_ARGS = re.compile(r"argparse|optparse|sys\.argv")
_TABULAR = re.compile(r"\bcsv\b|read_csv|parquet|openpyxl|jsonlines")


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
    """Return (scoped paths, ignored-but-tracked paths), both without the target's OUTPUT_DIR."""
    def scoped(paths):
        return sorted(p for p in set(paths) if not p.startswith(OUTPUT_DIR))
    if is_git:
        # ls-files paths are relative to the target, so its own output folder is a plain prefix
        listed = _lines(_git(target, "ls-files", "-z", "--cached", "--others", "--exclude-standard"), b"\0")
        ignored = _lines(_git(target, "ls-files", "-z", "--cached", "--ignored", "--exclude-standard"), b"\0")
        # tracked files stay in scope even when an ignore pattern matches them
        return scoped(listed), scoped(ignored)
    found = []
    for dirpath, dirs, names in os.walk(target):
        dirs[:] = [d for d in dirs if d != ".git"]
        rel = os.path.relpath(dirpath, target).replace(os.sep, "/")
        found += [n if rel == "." else rel + "/" + n for n in names]
    return scoped(found), []


def _is_git(target: str) -> bool:
    proc = _git(target, "rev-parse", "--is-inside-work-tree")
    return proc.returncode == 0 and proc.stdout.strip() == b"true"


def _git_state(target: str):
    head = _git(target, "rev-parse", "HEAD")
    commit = head.stdout.decode().strip() if head.returncode == 0 else None
    prefix = _git(target, "rev-parse", "--show-prefix").stdout.decode("utf-8", "replace").strip()
    status = _lines(_git(target, "status", "--porcelain", "--ignore-submodules=dirty", "--", "."))
    # the target's own security-scan output folder never counts as a change
    dirty = any(not s[3:].lstrip('"').startswith(prefix + OUTPUT_DIR) for s in status)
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


def _classify_value(val: str) -> str:
    if not val.strip():
        return "empty"
    if _TEMPLATE.search(val):
        return "template"
    if _TEST_KEY.search(val):
        return "test-key"
    return "placeholder" if _PLACEHOLDER.search(val) else "looks-live"


def _later_value(lines: list, n: int, kind: str, path=None, closes=None):
    """(value, 0-based lines holding it) for the multi-line value line n opens (redact.value_lines, with the file's
    comment rule and closes, the blob's one bracket map), else ("", [])."""
    opened = value_lines(lines, n - 1, kind, comment=_comment(path, kind), closes=closes)
    held = opened[1] if opened else []
    first = re.sub(r"^- ", "", next((lines[i].strip() for i in held if lines[i].strip()), ""))
    spans = literal_spans(first)
    if spans and spans[0][0] == 0:  # a literal leads the line: its contents, not a comment after it
        return first[spans[0][1]:spans[0][2]], held
    return first.rstrip(",)]}").strip("\"'"), held


def _match_values(text: str, path=None):
    """Yield (1-based line, pattern, value, 0-based lines that hold the value) for each secret-like match."""
    lines, pem, kind, closes = text.splitlines(), set(), _kind(path, text), {}
    for n, line in enumerate(lines, 1):
        if n - 1 in pem:
            continue
        if _PEM_BEGIN.search(line) and not _PEM_ESCAPED.search(line):
            held = []
            for i in range(n, len(lines)):
                if _PEM_END.search(lines[i]) or not _PEM_LINE.fullmatch(lines[i].strip()):
                    break
                held.append(i)
            pem.update(held)
            body = "".join(lines[i].strip() for i in held if _PEM_BODY.fullmatch(lines[i].strip()))
            yield n, "private-key", body, held
            continue
        for m in _CRED.finditer(line):
            val = next(g for g in (m.group("d"), m.group("s"), m.group("t"), m.group("u")) if g is not None)
            tail, held = line[m.start("v"):].strip(), []
            if tail in _OPENERS or not tail:
                val, held = _later_value(lines, n, kind, path, closes)
            yield n, "credential-assignment", val, held
        m = _SHAPE.search(line)
        if m:
            yield n, "credential-shape", m.group(0), []


def _masked(text: str, path: str):
    """(masked lines a PEM body is dropped from, how many of them come from each line and the lines before it)."""
    aligned = mask_lines(text.splitlines(), path)
    return [m for m in aligned if m is not None], list(itertools.accumulate(m is not None for m in aligned))


def _history_leads(target: str):
    """Return (leads, truncated) from masked blobs of credential-like paths in all history."""
    prefix = _git(target, "rev-parse", "--show-prefix").stdout.decode("utf-8", "replace").strip()
    log = _git(target, "log", "--all", "--name-only", "-z", "--format=%x01%H")
    leads, seen, commit, reads = [], set(), None, 0
    for tok in _lines(log, b"\0"):
        if tok.startswith("\x01"):
            commit = tok[1:]
            continue
        full = tok.lstrip("\n")
        rel = full[len(prefix):]
        base = rel.rsplit("/", 1)[-1].lower()
        if not full.startswith(prefix) or not any(fnmatch.fnmatchcase(base, g) for g in _HIST_PATHS):
            continue
        if reads >= MAX_READS:
            return leads, True
        reads += 1
        blob = _git(target, "cat-file", "blob", "%s:%s" % (commit, full))
        if blob.returncode != 0 or len(blob.stdout) > _MAX_BLOB or b"\0" in blob.stdout:
            continue
        text = blob.stdout.decode("utf-8", "replace")
        found, masked = list(_match_values(text, rel)), None
        for line, pattern, val, _ in found:
            h8 = hashlib.sha256(val.encode("utf-8")).hexdigest()[:8]
            if (rel, h8) in seen:
                continue
            if len(leads) >= MAX_LEADS:
                return leads, True
            seen.add((rel, h8))
            if pattern == "private-key":
                context = [_PEM_BEGIN.search(text.splitlines()[line - 1]).group(0)]
            else:
                masked = masked or _masked(text, rel)  # each blob is masked once, by its file's rules
                at = masked[1][line - 1] - 1
                context = masked[0][max(0, at - 2):at + 3]
            leads.append({"commit": commit, "path": rel, "line": line, "pattern": pattern, "length": len(val),
                          "hash8": h8, "context": context, "classification": _classify_value(val)})
    return leads, False


def _lens_starts(target: str, files: list) -> dict:
    out = {k: [] for k in ("crypto", "deserialization", "iac", "memory-safety", "batch-etl", "ai-llm")}
    for f in files:
        if f["class"] in ("binary", "doc"):
            continue
        rel = f["path"]
        if f["class"] == "ci-iac":
            out["iac"].append(rel)
        try:
            data = _read(os.path.join(target, rel))
        except OSError:
            continue
        if len(data) > _MAX_BLOB:
            continue
        text = data.decode("utf-8", "replace")
        ext = os.path.splitext(rel)[1].lower()
        for lens, rx in _LENSES.items():
            if (lens != "memory-safety" or ext in _NATIVE) and rx.search(text):
                out[lens].append(rel)
        if f["class"] in ("code", "script") and _ARGS.search(text) and _TABULAR.search(text):
            out["batch-etl"].append(rel)
    return {k: sorted(v) for k, v in out.items()}


def _commit_reachable(target: str, commit) -> bool:
    if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-fA-F]{7,64}", commit):
        return False
    proc = _git(target, "for-each-ref", "--contains", commit)
    return proc.returncode == 0 and bool(proc.stdout.strip())


def _lead_for(finding: dict, leads: list):
    """The history lead holding the finding's secret (same path and hash8), or None."""
    h8 = finding.get("secret_hash8")
    return next((l for l in leads if h8 is not None and l["path"] == finding.get("file") and l["hash8"] == h8), None)


def load_prior(path: str) -> list:
    """Return the findings list of a prior findings.json; ValueError when unusable."""
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, ValueError) as exc:
        raise ValueError("cannot read prior findings: %s" % path) from exc
    items = doc.get("findings") if isinstance(doc, dict) else doc
    if not isinstance(items, list) or not all(isinstance(i, dict) for i in items):
        raise ValueError("prior findings malformed: %s" % path)
    return items


def build(target: str, prior=None) -> dict:
    danger = git_danger(target)
    if danger:
        raise GitConfigDanger(danger)
    is_git = _is_git(target)
    commit, dirty = _git_state(target) if is_git else (None, True)
    canon = canonical_path(target)
    doc = {"target_path": canon, "repo_slug": slug_for(canon), "git": is_git, "commit": commit, "dirty": dirty}
    doc.update(_scope(target, is_git))
    leads, truncated = _history_leads(target) if is_git else ([], False)
    doc.update({"history_leads": leads, "history_leads_truncated": truncated,
                "lens_starts": _lens_starts(target, doc["files"])})
    if prior is not None:
        pinned = [f for f in prior if f.get("commit")]
        live = {str(f.get("id")): _commit_reachable(target, f["commit"]) for f in pinned}
        found = {str(f.get("id")): _lead_for(f, leads) for f in pinned}
        hashed = {str(f.get("id")): isinstance(f.get("secret_hash8"), str) for f in pinned}
        # no lead matched is no proof the secret left history when the leads were cut short or nothing could match
        doc["history_reachable"] = {i: True if live[i] or found[i] is not None
                                    else None if truncated or not hashed[i] else False for i in live}
        # an unreachable commit whose secret a lead still holds is re-pinned to the lead's commit
        doc["history_repin"] = {i: found[i]["commit"] for i in live if not live[i] and found[i] is not None}
    return doc


def scope(doc: dict) -> dict:
    """The agents' scope.json: target, commit, the small sections, then the in-scope paths by class; no hashes."""
    files = {}
    for f in doc["files"]:
        files.setdefault(f["class"], []).append(f["path"])
    return {"target_path": doc["target_path"], "commit": doc["commit"], "ignored_tracked": doc["ignored_tracked"],
            "history_leads": [{k: v for k, v in l.items() if k != "hash8"} for l in doc["history_leads"]],
            "lens_starts": doc["lens_starts"], "files": files}


def scope_text(value, inline=False):
    """scope.json's JSON: dicts and lists one item per line (one path per line), a dict inside a list (a history
    lead) on one line, so one Read of 2,000 lines holds a repo of about 1,500 paths."""
    if isinstance(value, list):
        items, ends = [scope_text(x, True) for x in value], "[]"
    elif isinstance(value, dict) and not inline:
        items, ends = [json.dumps(k) + ": " + scope_text(v) for k, v in value.items()], "{}"
    else:
        return json.dumps(value)
    return ends[0] + "\n" + ",\n".join(items) + "\n" + ends[1] if items else ends


def main(argv):
    if (len(argv) not in (4, 6) or argv[2] != "--out" or (len(argv) == 6 and argv[4] != "--prior")
            or not os.path.isdir(argv[1])):
        print("usage: scan_prep.py <target> --out <work_dir> [--prior <findings.json>]", file=sys.stderr)
        return 2
    try:
        prior = load_prior(argv[5]) if len(argv) == 6 else None
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    try:
        doc = build(argv[1], prior)
    except GitConfigDanger as exc:
        print("".join("%s %s\n" % pair for pair in exc.args[0]), end="")
        return 3
    os.makedirs(argv[3], exist_ok=True)
    for name, text in (("scan-prep.json", json.dumps(doc, indent=2)), ("scope.json", scope_text(scope(doc)))):
        with open(os.path.join(argv[3], name), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
