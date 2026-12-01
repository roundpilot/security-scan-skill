#!/usr/bin/env python3
"""s10: apply the fact-check agents' verdicts to findings.json (references/orchestrator-rules.md, Applying the verdict).

Usage: apply_s10.py <findings.json> <work_dir> [--history <memory_dir>]

Reads the security-scan:s10 results in <work_dir>/agents/ (the newest reply naming an id decides it),
<work_dir>/s10-skip.json (restored ids s10 may skip) and <work_dir>/s5.json (records restored whole).
A skip-listed finding that passes the snippet pre-check and has no reply is stamped
s10-skipped-unchanged and counted; every other finding needs its own `ID:` block. A missing,
repeated, shared or unparsable block applies nothing for that id. findings.json is rewritten in
place and the applied ids go to <work_dir>/s10-applied.json, so a re-run after a re-dispatch applies
each block once. A REJECTED finding whose pre-check fails is HALLUCINATED_REF, else FALSE_POSITIVE.

Prints `<id>: CORRECTED not applied: ...`, `id <old> -> <new>`, chain changes, a tally,
`re-dispatch: <ids>`, `fresh s6: <ids>` (voided restores) and the validator's violations.
Exit: 0 | 1 the written document fails validation | 2 bad input or arguments.
"""
import argparse
import copy
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from check_snippets_match_source import check_finding  # noqa: E402
from file_hash import hash_files  # noqa: E402
from finding_id import chain_id, finding_id  # noqa: E402
from prefilter import _confirmed, load_history  # noqa: E402
import validate_findings  # noqa: E402

SCHEMA = os.path.join(HERE, "findings.schema.json")
AGENT = "security-scan:s10"
LEDGER = "s10-applied.json"
HEADER = re.compile(r"ID:\s*(.*)")
ID = re.compile(r"\b[0-9a-f]{16}(?:-[0-9]+)?\b")
ARROW = re.compile(r"(?= -> )")
ID_INPUTS = {"file", "cwe", "sink_symbol"}
CITES = {"file", "source_ref", "sink_ref", "also_seen_at"}
VOIDS = {"file", "sink_ref", "cwe", "sink_symbol"}
NOT_CORRECTABLE = {"id", "verification"}  # derived here or owned by the stages


def _load(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def _work(work_dir, name, default):
    path = os.path.join(work_dir, name)
    return _load(path) if os.path.exists(path) else default


def blocks(text):
    """{id: its non-blank lines} for one reply; None for an id whose block is repeated or shared."""
    found = []
    for line in (raw.strip() for raw in text.splitlines()):
        m = HEADER.match(line)
        if m and found and not found[-1][1]:  # a header right under a header shares its block
            found[-1][0].extend(ID.findall(m.group(1)))
        elif m:
            found.append([ID.findall(m.group(1)), []])
        elif line and found:
            found[-1][1].append(line)
    out = {}
    for ids, lines in found:
        for i in ids:
            out[i] = None if i in out or len(ids) > 1 else lines
    return out


def load_replies(work_dir):
    """Every s10 reply's blocks, merged oldest first so the newest reply naming an id decides it."""
    adir = os.path.join(work_dir, "agents")
    paths = [os.path.join(adir, n) for n in os.listdir(adir) if n.endswith(".json")] if os.path.isdir(adir) else []
    out = {}
    for path in sorted(paths, key=lambda p: (os.path.getmtime(p), p)):
        try:
            rec = _load(path)
        except (OSError, ValueError, RecursionError):
            continue
        if isinstance(rec, dict) and rec.get("type") == AGENT and isinstance(rec.get("text"), str):
            out.update(blocks(rec["text"]))
    return out


def verdict(lines):
    """("VERIFIED", None), ("REJECTED", reason) or ("CORRECTED", [bodies]); (None, None) unless exactly one outcome."""
    v = [s for s in lines if re.fullmatch(r"VERIFIED\.?", s)]
    c = [s[len("CORRECTED:"):].strip() for s in lines if s.startswith("CORRECTED:")]
    r = [s[len("REJECTED:"):].strip() for s in lines if s.startswith("REJECTED:")]
    if len(v) == 1 and not c and not r:
        return "VERIFIED", None
    if len(r) == 1 and r[0] and not c and not v:
        return "REJECTED", r[0]
    if c and not v and not r:
        return "CORRECTED", c
    return None, None


def correction(body):
    """(field, value) from `<field>: <what was wrong> -> <JSON value>`, taking the rightmost ` -> ` whose rest parses; else None."""
    field, sep, rest = body.partition(":")
    field = field.strip().strip("`")
    if not sep or not field or field.split(".")[0] in NOT_CORRECTABLE:
        return None
    for m in reversed(list(ARROW.finditer(rest))):
        try:
            return field, json.loads(rest[m.start() + 4:])
        except (ValueError, RecursionError):
            pass
    return None


def _set(rec, field, value):
    """Overwrite an existing, possibly dotted, field and return its old value; KeyError or TypeError when absent."""
    *parents, leaf = field.split(".")
    for p in parents:
        rec = rec[p]
    if not isinstance(rec, dict) or leaf not in rec:
        raise KeyError(field)
    was, rec[leaf] = rec[leaf], value
    return was


def _history(fid, docs, n):
    """(status, first_seen_run) s5 would give fid (cross-run.md s5, case 2); new in run n when not known-confirmed."""
    conf = [_confirmed(d) for d in docs]
    hist = next((c[fid] for c in reversed(conf) if fid in c), None)
    if hist is None:
        return "new", n
    gone = fid not in conf[-1] and isinstance(docs[-1].get("findings"), list)
    return ("regressed" if gone else "carried"), hist.get("first_seen_run")


def _new_id(f, held):
    """The id f's (file, cwe, sink_symbol) derive, suffixed after every holder of that base in held; None if the base is unchanged."""
    if not (isinstance(f["file"], str) and isinstance(f["sink_symbol"], str)
            and isinstance(f["cwe"], (str, type(None)))):
        return None  # the validator reports the bad field
    base = finding_id(f["file"], f["cwe"] or "", f["sink_symbol"])
    if f["id"].partition("-")[0] == base:
        return None
    taken = [int(h.partition("-")[2] or 1) for h in held if h.partition("-")[0] == base]
    return "%s-%d" % (base, max(taken) + 1) if taken else base


def _rehash(f, target):
    """Recompute cited_file_hashes over the file, refs and also_seen_at; return an error message or None."""
    refs = [f.get("source_ref"), f.get("sink_ref")] + list(f.get("also_seen_at") or [])
    paths = [f["file"]] + [r.rsplit(":", 1)[0] for r in refs if isinstance(r, str)]
    try:
        f["cited_file_hashes"] = [{"path": p, "sha256": h}
                                  for p, h in hash_files(target, list(dict.fromkeys(paths)), f.get("commit"))]
    except (OSError, ValueError, TypeError) as exc:
        return str(exc)
    return None


def _rejection(f, reason, bad_citation):
    """The rejected[] entry for an s10 REJECTED; a FALSE_POSITIVE carries sink_ref and cited_file_hashes for settlement."""
    r = {"id": f["id"], "title": f["title"], "file": f["file"], "line_start": f["line_start"],
         "reason_code": "HALLUCINATED_REF" if bad_citation else "FALSE_POSITIVE", "reason": reason,
         "rejected_at_stage": "s10", "duplicate_of": None, "cvss_vector": f["cvss_vector"]}
    if not bad_citation:
        r.update(sink_ref=f["sink_ref"], cited_file_hashes=f["cited_file_hashes"])
    return r


def _errors(doc):
    """The validator's (pointer, message) violations for doc."""
    schema = _load(SCHEMA)
    errs = []
    version = doc.get("schema_version") if isinstance(doc, dict) else None
    if isinstance(version, str) and version not in schema.get("x-known-versions", []):
        errs.append(("/schema_version", "unknown schema_version %r" % version))
    validate_findings.walk(doc, schema, "", errs)
    validate_findings.cross_checks(doc, errs)
    return errs


def apply(path, work_dir, memory_dir=None):
    doc = _load(path)
    if _errors(doc):
        raise ValueError("%s fails validation; fix it before s10" % path)
    run = doc["run"]
    target = run["target_path"]
    if not os.path.isdir(target):
        raise ValueError("run.target_path is not a directory: %s" % target)
    docs, bad = load_history(memory_dir)
    if bad:
        print("unreadable history: %s" % " ".join(bad))
    docs = [] if run["mode"] == "fresh" else docs
    skip_ids = {i for i in _work(work_dir, "s10-skip.json", []) if isinstance(i, str)}
    restored = {r.get("id") for r in _work(work_dir, "s5.json", {}).get("restored", []) if isinstance(r, dict)}
    done = {i for i in _work(work_dir, LEDGER, []) if isinstance(i, str)}
    replies = load_replies(work_dir)
    findings, rejected = doc["findings"], doc["rejected"]

    bad_citation = {}
    for f in findings:
        problems = []
        check_finding(f, target, problems)
        bad_citation[f["id"]] = bool(problems)
    # a pre-check violation or a reply voids the skip (cross-run.md s5)
    skipped = {f["id"] for f in findings if f["id"] in skip_ids - done
               and f["id"] not in replies and not bad_citation[f["id"]]}
    for f in findings:
        if f["id"] in skipped and "s10-skipped-unchanged" not in f["verification"]["verified_by"]:
            f["verification"]["verified_by"].append("s10-skipped-unchanged")
    doc["coverage"]["stage_counts"]["s10_skipped_unchanged"] = len(skipped)

    renames, gone, redispatch, fresh = {}, set(), [], []
    tally = {"VERIFIED": 0, "CORRECTED": 0, "REJECTED": 0}
    for f in list(findings):
        fid = f["id"]
        if fid in done or fid in skipped:
            continue
        kind, arg = verdict(replies.get(fid) or [])
        if kind == "CORRECTED":
            new, entries = copy.deepcopy(f), []
            for body in arg:
                fix = correction(body)
                try:
                    entries.append({"field": fix[0], "was": _set(new, *fix), "now": fix[1], "stage": "s10"})
                except (KeyError, TypeError):  # no JSON value (fix is None) or a field the finding lacks
                    print("%s: CORRECTED not applied: %s" % (fid, body))
                    kind = None
        if kind is None:
            redispatch.append(fid)
            continue
        done.add(fid)
        tally[kind] += 1
        if kind == "REJECTED":
            findings.remove(f)
            rejected.append(_rejection(f, arg, bad_citation[fid]))
            gone.add(fid)
            continue
        if kind == "CORRECTED":
            roots = {e["field"].split(".")[0] for e in entries}
            voided = fid in restored and bool(roots & VOIDS)
            ver = new["verification"]
            if voided:  # a voided restore inherits nothing (orchestrator-rules.md)
                ver["verified_by"], ver["corrections"] = [], entries
            else:
                ver["corrections"] += entries
            if roots & CITES:
                err = _rehash(new, target)
                if err:
                    print("%s: cited_file_hashes not updated: %s" % (fid, err))
            nid = _new_id(new, {x["id"] for x in findings + rejected if x is not f}) if roots & ID_INPUTS else None
            if nid:
                print("id %s -> %s" % (fid, nid))
                if "-" in nid:
                    doc["coverage"]["truncation_notes"].append("s10: %s recomputed onto a held id, now %s" % (fid, nid))
                new["id"], renames[fid] = nid, nid
                new["status"], new["first_seen_run"] = _history(nid, docs, run["n"])
                done.add(nid)
            if voided:
                fresh.append(new["id"])
            f.clear()
            f.update(new)
        f["verification"]["verified_by"].append("s10")

    for ch in list(doc["chains"]):
        steps = [renames.get(s, s) for s in ch["steps"] if s not in gone]
        if not steps:
            doc["chains"].remove(ch)
            print("chain %s dropped" % ch["id"])
            continue
        cid = chain_id(steps)
        if cid != ch["id"]:
            print("chain %s -> %s" % (ch["id"], cid))
        ch["steps"], ch["id"] = steps, cid
    for r in rejected:
        r["duplicate_of"] = renames.get(r["duplicate_of"], r["duplicate_of"])
    known = set().union(*(_confirmed(d) for d in docs))
    run["apparently_fixed"] = sorted(known - {f["id"] for f in findings})

    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2)
    os.replace(tmp, path)
    with open(os.path.join(work_dir, LEDGER), "w", encoding="utf-8") as fh:
        json.dump(sorted(done), fh)

    print("verified %d, corrected %d, rejected %d, skipped %d" % (
        tally["VERIFIED"], tally["CORRECTED"], tally["REJECTED"], len(skipped)))
    if redispatch:
        print("re-dispatch: %s" % " ".join(redispatch))
    if fresh:
        print("fresh s6: %s" % " ".join(fresh))
    errs = _errors(doc)
    for ptr, msg in errs:
        print("%s: %s" % (ptr or "/", msg))
    if errs:
        print("\n%d violation(s)" % len(errs))
        return 1
    return 0


def main(argv):
    ap = argparse.ArgumentParser(prog="apply_s10.py")
    ap.add_argument("findings")
    ap.add_argument("work_dir")
    ap.add_argument("--history")
    a = ap.parse_args(argv)
    # a narrow stdout (cp1252 on a Windows pipe) cannot carry arbitrary ids or reasons
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    try:
        return apply(a.findings, a.work_dir, a.history)
    except (OSError, ValueError, RecursionError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
