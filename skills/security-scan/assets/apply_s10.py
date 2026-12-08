#!/usr/bin/env python3
"""s10: apply the fact-check agents' verdicts to findings.json (references/orchestrator-rules.md, Applying the verdict).

Usage: apply_s10.py <findings.json> <work_dir> [--history <memory_dir>]

Reads the security-scan:s10 results in <work_dir>/agents/, <work_dir>/s10-skip.json (restored ids
s10 may skip) and <work_dir>/s5.json (records restored whole). A skip-listed finding that passes the
snippet pre-check, kept the also_seen_at it was restored with and has no reply is stamped
s10-skipped-unchanged and counted; every other finding needs its own `ID:` block. A missing,
repeated, shared, conflicting or unparsable block, or a correction that would fail the schema,
applies nothing for that id and lists it for re-dispatch; the blocks it was listed over stop
counting, so the re-dispatch reply decides. findings.json is rewritten in place; applied ids,
voided restores and superseded replies go to <work_dir>/s10-applied.json, so a re-run applies each
block once. A REJECTED finding whose pre-check fails is HALLUCINATED_REF, else FALSE_POSITIVE.
Exits 2 when run.prior_runs is non-empty outside fresh mode and no prior run loads from --history.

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
from check_snippets_match_source import check_finding, skip_set  # noqa: E402
from file_hash import hash_files  # noqa: E402
from finding_id import chain_id, finding_id  # noqa: E402
from prefilter import _confirmed, _fixed, load_history  # noqa: E402
import validate_findings  # noqa: E402

SCHEMA = os.path.join(HERE, "findings.schema.json")
AGENT = "security-scan:s10"
LEDGER = "s10-applied.json"
HEADER = re.compile(r"ID:\s*(.*)")
# markdown decoration before a reply line's keyword and around it and its colon or full stop; what follows is never touched
KEYWORD = re.compile(r"[\s*_#>`-]*(ID|VERDICT|CVSS|VERIFIED|CORRECTED|REJECTED)(?![A-Za-z0-9])[*_`]*(?:([:.])[*_`]*)?(?=\s|$)")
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


def plain(line):
    """line with the markdown decoration around its leading keyword and colon removed (KEYWORD)."""
    m = KEYWORD.match(line)
    return m.group(1) + (m.group(2) or "") + line[m.end():] if m else line


def blocks(text):
    """{id: its non-blank lines, keywords undecorated} for one reply; None for an id whose block is repeated or shared."""
    found = []
    for line in (plain(raw.strip()) for raw in text.splitlines()):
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
    """{id: [(agent file name, its block lines or None), ...]} over every s10 reply that names the id."""
    adir = os.path.join(work_dir, "agents")
    out = {}
    for name in sorted(os.listdir(adir)) if os.path.isdir(adir) else []:
        try:
            rec = _load(os.path.join(adir, name)) if name.endswith(".json") else None
        except (OSError, ValueError, RecursionError):
            continue
        if isinstance(rec, dict) and rec.get("type") == AGENT and isinstance(rec.get("text"), str):
            for i, lines in blocks(rec["text"]).items():
                out.setdefault(i, []).append((name, lines))
    return out


def verdict(lines):
    """("VERIFIED", None), ("REJECTED", reason) or ("CORRECTED", [bodies]); (None, None) unless exactly one outcome."""
    v = [s for s in lines if re.fullmatch(r"VERIFIED[.:]?(?:\s.*)?", s)]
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


def decide(fid, mentions):
    """The one outcome every block for fid gives, CORRECTED as [(field, value)]; (None, None) if missing, broken or conflicting."""
    found = set()
    for _, lines in mentions:
        kind, arg = verdict(lines or [])
        if kind == "CORRECTED":
            fixes = [correction(body) for body in arg]
            for body, fix in zip(arg, fixes):
                if fix is None:
                    print("%s: CORRECTED not applied: %s" % (fid, body))
            kind, arg = (None, None) if None in fixes else (kind, json.dumps(fixes, sort_keys=True))
        if kind is None:
            return None, None
        found.add((kind, arg))
    if len(found) != 1:
        return None, None
    kind, arg = found.pop()
    return kind, json.loads(arg) if kind == "CORRECTED" else arg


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


def _correct(f, fixes, was_restored, target, held, docs, n, item):
    """(corrected copy of f, whether it voids a restore); ValueError when a field is absent, a file unhashable or the schema fails."""
    new, entries = copy.deepcopy(f), []
    for field, value in fixes:
        try:
            entries.append({"field": field, "was": _set(new, field, value), "now": value, "stage": "s10"})
        except (KeyError, TypeError):
            raise ValueError("%s is not a field of the finding" % field)
    roots = {field.split(".")[0] for field, _ in fixes}
    voided = was_restored and bool(roots & VOIDS)
    ver = new["verification"]
    if voided:  # a voided restore inherits nothing (orchestrator-rules.md)
        ver["verified_by"], ver["corrections"] = [], entries
    else:
        ver["corrections"] += entries
    if "s10" not in ver["verified_by"]:
        ver["verified_by"].append("s10")
    err = _rehash(new, target) if roots & CITES else None
    if err:
        raise ValueError("cited_file_hashes: %s" % err)
    nid = _new_id(new, held) if roots & ID_INPUTS else None
    if nid:
        new["id"] = nid
        new["status"], new["first_seen_run"] = _history(nid, docs, n)
    errs = []
    validate_findings.walk(new, item, "/findings/%s" % f["id"], errs)
    if errs:
        raise ValueError("%s: %s" % errs[0])
    return new, voided


def write_json(path, doc, stale=None):
    """Write doc to path through path.tmp, refusing a symlinked folder, file or tmp; stale is removed just before the swap."""
    tmp = path + ".tmp"
    for p in (os.path.dirname(os.path.abspath(path)), path, tmp):
        # a scanned repo can commit a symlink at the output path to redirect this write
        if os.path.islink(p):
            raise OSError("refusing to write through the symlink %s" % p)
    if os.path.lexists(tmp):
        os.remove(tmp)
    with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644), "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2)
    if stale and os.path.exists(stale):
        os.remove(stale)
    os.replace(tmp, path)


def _errors(doc, schema):
    """The validator's (pointer, message) violations for doc."""
    errs = []
    version = doc.get("schema_version") if isinstance(doc, dict) else None
    if isinstance(version, str) and version not in schema.get("x-known-versions", []):
        errs.append(("/schema_version", "unknown schema_version %r" % version))
    validate_findings.walk(doc, schema, "", errs)
    validate_findings.cross_checks(doc, errs)
    return errs


def apply(path, work_dir, memory_dir=None):
    doc, schema = _load(path), _load(SCHEMA)
    if _errors(doc, schema):
        raise ValueError("%s fails validation; fix it before s10" % path)
    run = doc["run"]
    target = run["target_path"]
    if not os.path.isdir(target):
        raise ValueError("run.target_path is not a directory: %s" % target)
    docs, bad = load_history(memory_dir)
    if run["mode"] != "fresh" and run["prior_runs"] and len(docs) == len(bad):
        raise ValueError("run.prior_runs lists %d run(s) but no prior findings.json loaded from --history %s"
                         % (len(run["prior_runs"]), memory_dir))
    if bad:
        print("unreadable history: %s" % " ".join(bad))
    docs = [] if run["mode"] == "fresh" else docs
    findings, rejected = doc["findings"], doc["rejected"]
    restored_recs = _work(work_dir, "s5.json", {}).get("restored", [])
    restored = {r.get("id") for r in restored_recs if isinstance(r, dict)}
    skip_ids = skip_set({i for i in _work(work_dir, "s10-skip.json", []) if isinstance(i, str)}, restored_recs, findings)
    ledger = _work(work_dir, LEDGER, {})
    if not isinstance(ledger, dict):
        raise ValueError("%s in %s is not a ledger object" % (LEDGER, work_dir))
    done, fresh = set(ledger.get("applied", [])), list(ledger.get("fresh_s6", []))
    superseded = dict(ledger.get("superseded", {}))
    replies = load_replies(work_dir)
    # a re-dispatch supersedes the blocks it was issued over
    live = {i: [m for m in ms if m[0] not in superseded.get(i, [])] for i, ms in replies.items()}

    bad_citation = {}
    for f in findings:
        problems = []
        check_finding(f, target, problems)
        bad_citation[f["id"]] = bool(problems)
    # a pre-check violation, an s7 location or a reply voids the skip (cross-run.md s5)
    skipped = {f["id"] for f in findings if f["id"] in skip_ids - done
               and f["id"] not in replies and not bad_citation[f["id"]]}
    for f in findings:
        if f["id"] in skipped and "s10-skipped-unchanged" not in f["verification"]["verified_by"]:
            f["verification"]["verified_by"].append("s10-skipped-unchanged")
    doc["coverage"]["stage_counts"]["s10_skipped_unchanged"] = len(skipped)

    renames, gone, redispatch = {}, set(), []
    tally = {"VERIFIED": 0, "CORRECTED": 0, "REJECTED": 0}
    item = schema["properties"]["findings"]["items"]
    for f in list(findings):
        fid = f["id"]
        if fid in done or fid in skipped:
            continue
        kind, arg = decide(fid, live.get(fid, []))
        if kind == "CORRECTED":
            held = {x["id"] for x in findings + rejected if x is not f}
            try:
                new, voided = _correct(f, arg, fid in restored, target, held, docs, run["n"], item)
            except ValueError as exc:
                print("%s: CORRECTED not applied: %s" % (fid, exc))
                kind = None
        if kind is None:
            redispatch.append(fid)
            superseded[fid] = sorted({name for name, _ in replies.get(fid, [])})
            continue
        done.add(fid)
        tally[kind] += 1
        if kind == "REJECTED":
            findings.remove(f)
            rejected.append(_rejection(f, arg, bad_citation[fid]))
            gone.add(fid)
        elif kind == "VERIFIED":
            if "s10" not in f["verification"]["verified_by"]:
                f["verification"]["verified_by"].append("s10")
        else:
            if new["id"] != fid:
                print("id %s -> %s" % (fid, new["id"]))
                if "-" in new["id"]:
                    doc["coverage"]["truncation_notes"].append(
                        "s10: %s recomputed onto a held id, now %s" % (fid, new["id"]))
                renames[fid] = new["id"]
                done.add(new["id"])
            if voided:
                fresh.append(new["id"])
            f.clear()
            f.update(new)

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
    conf, closed = [_confirmed(d) for d in docs], set()
    for d, c in zip(docs, conf):  # a prior run's fixed id stays closed until a later run reports it again
        closed = (closed - set(c)) | _fixed(d)
    # an id a fix-check confirmed fixed, or one a finding moved from, is not merely absent
    run["apparently_fixed"] = sorted(set().union(*conf) - {f["id"] for f in findings} - closed
                                     - {x["id"] for x in run.get("fixed") or []} - {f.get("moved_from") for f in findings})

    write_json(path, doc)
    with open(os.path.join(work_dir, LEDGER), "w", encoding="utf-8") as fh:
        json.dump({"applied": sorted(done), "fresh_s6": fresh, "superseded": superseded}, fh, indent=2)

    print("verified %d, corrected %d, rejected %d, skipped %d" % (
        tally["VERIFIED"], tally["CORRECTED"], tally["REJECTED"], len(skipped)))
    if redispatch:
        print("re-dispatch: %s" % " ".join(redispatch))
    if fresh:
        print("fresh s6: %s" % " ".join(fresh))
    errs = _errors(doc, schema)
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
