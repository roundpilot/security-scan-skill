#!/usr/bin/env python3
"""Per-file deep-dive coverage across runs, and what changed since the last run.

The ledger holds paths, hashes, classes, line-count evidence and run numbers only, never source text.

Usage:
    ledger.py diff <memory_dir> <work_dir> [--skill-root <dir>]
        Compare <memory_dir>/ledger.json with <work_dir>/scan-prep.json and write <work_dir>/changes.json.
    ledger.py update <memory_dir> <work_dir> --run <n> [--skill-root <dir>]
        Rewrite the ledger from this run's scan-prep.json, boundary-files.json and s4 agent transcripts,
        and write the cumulative totals and this run's distinct in-scope files read by s4 agents
        to <work_dir>/ledger-totals.json for the s9 assembler.
    ledger.py reset <memory_dir>
        Delete the ledger.
    Exit 2 on a usage error, an unreadable scan-prep.json or a skill root without lenses.
"""
from __future__ import annotations

import argparse
import json
import os
import posixpath
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from file_hash import normalised_sha256  # noqa: E402
from scan_prep import _git, git_danger  # noqa: E402

SKILL_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ATTACK_SURFACE = {"code", "config", "template", "ci-iac", "script"}
_LINE = re.compile(r"\s*(\d+)\t")
_LENS = re.compile(r"lens:\s*([A-Za-z0-9_-]+)")
_COMMIT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_DRIVE = re.compile(r"[A-Za-z]:/")


def _load(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError, RecursionError):
        return None


def _save(path, obj):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(obj, fh, indent=2, sort_keys=True)
        fh.write("\n")
    os.replace(tmp, path)


def norm_path(p: str) -> str:
    p = posixpath.normpath(p.replace(chr(92), "/"))
    return p[0].lower() + p[1:] if _DRIVE.match(p) else p


def _fold(key: str) -> str:
    # Windows drive and UNC paths compare case-insensitively
    return key.lower() if _DRIVE.match(key) or key.startswith("//") else key


def _text(content) -> str:
    if isinstance(content, list):
        return "\n".join(b["text"] for b in content if isinstance(b, dict) and isinstance(b.get("text"), str))
    return content if isinstance(content, str) else ""


def read_ranges(transcript_path: str) -> dict:
    """Normalised absolute path -> the line numbers the transcript's successful Read results returned."""
    reads, out = {}, {}
    try:
        fh = open(transcript_path, encoding="utf-8", errors="replace")
    except OSError:
        return out
    with fh:
        for raw in fh:
            try:
                entry = json.loads(raw)
            except ValueError:
                continue
            msg = entry.get("message") if isinstance(entry, dict) else None
            blocks = msg.get("content") if isinstance(msg, dict) else None
            results = []
            for b in blocks if isinstance(blocks, list) else []:
                if not isinstance(b, dict):
                    continue
                inp = b.get("input")
                path = inp.get("file_path") if isinstance(inp, dict) else None
                if (b.get("type") == "tool_use" and b.get("name") == "Read" and isinstance(path, str)
                        and isinstance(b.get("id"), str)):
                    reads[b["id"]] = path
                elif (b.get("type") == "tool_result" and isinstance(b.get("tool_use_id"), str)
                      and b["tool_use_id"] in reads and not b.get("is_error")):
                    results.append(b)
            meta = entry.get("toolUseResult")
            f = meta.get("file") if isinstance(meta, dict) else None
            structured = (len(results) == 1 and isinstance(f, dict) and isinstance(f.get("startLine"), int)
                          and isinstance(f.get("numLines"), int))
            for b in results:
                # split on \n only: splitlines would cut a file line at a form feed and fake a prefix
                found = (_LINE.match(line) for line in _text(b.get("content")).split("\n"))
                got = {int(m.group(1)) for m in found if m}
                if structured:
                    # startLine is 1-based; when both sources exist, only lines they agree on count
                    span = set(range(f["startLine"], f["startLine"] + f["numLines"]))
                    got = span & got if got else span
                out.setdefault(norm_path(reads[b["tool_use_id"]]), set()).update(got)
    return out


def _hashes(folder: str) -> dict:
    out = {}
    for name in sorted(os.listdir(folder)) if os.path.isdir(folder) else []:
        if name.endswith(".md"):
            with open(os.path.join(folder, name), "rb") as fh:
                out[name[:-3]] = normalised_sha256(fh.read())
    return out


def lens_hashes(skill_root: str) -> dict:
    return _hashes(os.path.join(skill_root, "references", "lenses"))


def brief_hashes(skill_root: str) -> dict:
    return _hashes(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(skill_root))), "agents"))


def load_ledger(memory_dir: str):
    led = _load(os.path.join(memory_dir, "ledger.json"))
    return led if isinstance(led, dict) and isinstance(led.get("files"), dict) else None


def load_boundary(work_dir: str, ledger) -> list:
    """The run's boundary-files.json, else the ledger's list, as normalised relative paths."""
    paths = _load(os.path.join(work_dir, "boundary-files.json"))
    if not isinstance(paths, list):
        paths = (ledger or {}).get("boundary") or []
    return sorted({posixpath.normpath(p.replace(chr(92), "/")) for p in paths if isinstance(p, str)})


def _git_renames(target: str, commit) -> list:
    """(old, new) target-relative renames from git since commit; [] when git cannot tell."""
    if not isinstance(commit, str) or not _COMMIT.fullmatch(commit) or git_danger(target):
        return []
    if _git(target, "cat-file", "-e", commit + "^{commit}").returncode != 0:
        return []
    proc = _git(target, "diff", "-M", "--name-status", "--relative", "-z", commit, "--", ".")
    toks = proc.stdout.decode("utf-8", "replace").split("\0") if proc.returncode == 0 else []
    out, i = [], 0
    while i + 2 < len(toks):
        if toks[i].startswith("R"):
            out.append((toks[i + 1], toks[i + 2]))
        i += 3 if toks[i][:1] in ("R", "C") else 2
    return out


def _carry(src: dict, f: dict, valid_lenses: set) -> dict:
    """A file's entry with the prior coverage that still holds at its current hash and lens files."""
    dd, lenses = src.get("deep_dived"), src.get("lenses")
    run = dd.get("run") if isinstance(dd, dict) else None
    ok = type(run) is int and dd.get("sha256") == f["sha256"]
    return {"sha256": f["sha256"], "class": f["class"],
            "deep_dived": {"run": run, "sha256": f["sha256"]} if ok else None,
            "lenses": {k: v for k, v in lenses.items() if k in valid_lenses and v == f["sha256"]}
            if isinstance(lenses, dict) else {}}


def _plan(ledger, prep: dict, boundary: list, lens_hashes: dict, target_root: str):
    ledger = ledger if isinstance(ledger, dict) else {}
    files = ledger.get("files") if isinstance(ledger.get("files"), dict) else {}
    prior = {p: e for p, e in files.items() if isinstance(e, dict)}
    cur = {f["path"]: f for f in prep["files"]}
    added, deleted = set(cur) - set(prior), set(prior) - set(cur)
    renamed = []
    pairs = _git_renames(target_root, ledger.get("commit")) if prep.get("git") and added and deleted else []
    for old, new in pairs:
        if old in deleted and new in added:
            renamed.append([old, new])
            deleted.discard(old)
            added.discard(new)
    # what git did not pair (or no git at all) pairs by identical content, same file name first
    for old in sorted(deleted):
        same = [p for p in added if cur[p]["sha256"] == prior[old].get("sha256")]
        if same:
            new = min(same, key=lambda p: (posixpath.basename(p) != posixpath.basename(old), p))
            renamed.append([old, new])
            deleted.discard(old)
            added.discard(new)
    src = {new: old for old, new in renamed}
    prior_lenses = ledger.get("lens_hashes") if isinstance(ledger.get("lens_hashes"), dict) else {}
    # a lens entry holds only while its lens file is unchanged and still there
    valid = {n for n, h in lens_hashes.items() if prior_lenses.get(n) == h}
    files = {p: _carry(prior.get(src.get(p, p), {}), f, valid) for p, f in cur.items()}
    changed = sorted(p for p in cur if prior.get(src.get(p, p), {}).get("sha256") != cur[p]["sha256"])
    old_boundary = {p for p in ledger.get("boundary") or [] if isinstance(p, str)}
    touched = set(changed) | set(src)
    gone = deleted | {old for old, _ in renamed}
    # an empty file has nothing to deep-dive, so it never counts against coverage
    surface = [p for p, f in cur.items() if f["class"] in ATTACK_SURFACE and f["lines"] > 0]
    uncovered = sorted(p for p in surface if files[p]["deep_dived"] is None)
    return {"changed": changed, "added": sorted(added), "deleted": sorted(deleted), "renamed": sorted(renamed),
            "boundary_changed": bool((touched | gone) & (old_boundary | set(boundary))),
            "lenses_changed": sorted(set(lens_hashes) - valid),
            "uncovered": uncovered,
            "coverage": {"deep_dived": len(surface) - len(uncovered), "attack_surface": len(surface)}}, files


def diff(ledger, prep: dict, boundary: list, lens_hashes: dict, target_root: str) -> dict:
    return _plan(ledger, prep, boundary, lens_hashes, target_root)[0]


def _agents(work_dir: str):
    """Yield ("chunk" or a lens name, read ranges) per s4 agent whose reply parsed."""
    adir = os.path.join(work_dir, "agents")
    for name in sorted(os.listdir(adir)) if os.path.isdir(adir) else []:
        rec = _load(os.path.join(adir, name)) if name.endswith(".json") else None
        if not isinstance(rec, dict) or rec.get("type") != "security-scan:s4" or rec.get("status") != "ok":
            continue
        tp = rec.get("transcript_path")
        if not isinstance(tp, str):
            continue
        desc = rec.get("description")
        if not desc:
            # the hook only learns descriptions at SubagentStop; the transcript's meta file has it
            meta = _load(os.path.splitext(tp)[0] + ".meta.json")
            desc = meta.get("description") if isinstance(meta, dict) else ""
        desc = desc.strip() if isinstance(desc, str) else ""
        lens = _LENS.match(desc)
        kind = "chunk" if desc.startswith("chunk:") else lens.group(1) if lens else None
        if kind:
            yield kind, read_ranges(tp)


def _prep(work_dir: str) -> dict:
    prep = _load(os.path.join(work_dir, "scan-prep.json"))
    files = prep.get("files") if isinstance(prep, dict) else None
    ok = isinstance(files, list) and isinstance(prep.get("target_path"), str) and all(
        isinstance(f, dict) and isinstance(f.get("path"), str) and isinstance(f.get("class"), str)
        and isinstance(f.get("sha256"), str) and type(f.get("lines")) is int and f["lines"] >= 0 for f in files)
    if not ok:
        raise ValueError("unreadable or malformed scan-prep.json in %s" % work_dir)
    return prep


def update(memory_dir: str, work_dir: str, run: int, skill_root: str = SKILL_ROOT) -> None:
    ledger, prep = load_ledger(memory_dir), _prep(work_dir)
    boundary, lenses = load_boundary(work_dir, ledger), lens_hashes(skill_root)
    _, files = _plan(ledger, prep, boundary, lenses, prep["target_path"])
    root, lines = prep["target_path"], {f["path"]: f["lines"] for f in prep["files"]}
    index, twins = {}, set()
    for p in files:
        key = _fold(norm_path(root + "/" + p))
        if key in index:
            twins.add(key)
        index[key] = p
    # files that differ only in case: a read cannot tell which one it was, so neither is credited
    for key in twins:
        del index[key]
    examined = set()
    for kind, ranges in _agents(work_dir):
        folded = {}
        for key, got in ranges.items():
            folded.setdefault(_fold(key), set()).update(got)
        for key, got in folded.items():
            path = index.get(key)
            if path is None or not got:
                continue
            examined.add(path)
            entry = files[path]
            if kind != "chunk":
                entry["lenses"][kind] = entry["sha256"]
            elif lines[path] > 0 and got.issuperset(range(1, lines[path] + 1)):
                entry["deep_dived"] = {"run": run, "sha256": entry["sha256"]}
    _save(os.path.join(memory_dir, "ledger.json"), {
        "commit": prep.get("commit"), "files": files, "boundary": boundary,
        "lens_hashes": lenses, "brief_hashes": brief_hashes(skill_root)})
    surface = [p for p, e in files.items() if e["class"] in ATTACK_SURFACE and lines[p] > 0]
    _save(os.path.join(work_dir, "ledger-totals.json"), {
        "deep_dived_total": sum(files[p]["deep_dived"] is not None for p in surface),
        "attack_surface_total": len(surface), "files_examined": len(examined)})


def main(argv):
    ap = argparse.ArgumentParser(prog="ledger.py")
    sub = ap.add_subparsers(dest="cmd")
    sub.required = True
    for cmd in ("diff", "update"):
        p = sub.add_parser(cmd)
        p.add_argument("memory_dir")
        p.add_argument("work_dir")
        p.add_argument("--skill-root", default=SKILL_ROOT)
        if cmd == "update":
            p.add_argument("--run", type=int, required=True)
    sub.add_parser("reset").add_argument("memory_dir")
    a = ap.parse_args(argv)
    if a.cmd == "reset":
        try:
            os.remove(os.path.join(a.memory_dir, "ledger.json"))
        except FileNotFoundError:
            pass
        return 0
    if a.cmd == "update" and a.run < 1:
        ap.error("--run must be 1 or more")
    if not os.path.isdir(os.path.join(a.skill_root, "references", "lenses")):
        ap.error("no references/lenses under --skill-root %s" % a.skill_root)
    try:
        prep = _prep(a.work_dir)
    except ValueError as exc:
        print("ledger: %s" % exc, file=sys.stderr)
        return 2
    ledger = load_ledger(a.memory_dir)
    if ledger is None and os.path.exists(os.path.join(a.memory_dir, "ledger.json")):
        print("ledger: unreadable ledger.json, %s" % (
            "replacing it" if a.cmd == "update" else "comparing as a first run"), file=sys.stderr)
    if a.cmd == "update":
        update(a.memory_dir, a.work_dir, a.run, a.skill_root)
        return 0
    _save(os.path.join(a.work_dir, "changes.json"), diff(
        ledger, prep, load_boundary(a.work_dir, ledger), lens_hashes(a.skill_root), prep["target_path"]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
