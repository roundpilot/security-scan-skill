#!/usr/bin/env python3
"""s9: assemble findings.json from the run's work directory and validate it (SKILL.md section 9).

Usage: assemble_findings.py <work_dir> --run <run.json> --s7 <s7.json> --s8 <s8.json>
                            --coverage <coverage.json> --out <output-dir>/findings.json
                            [--s6-failed <id>[,<id>...]]

Reads <work_dir>/s5.json, scan-prep.json and the s4 and s6 results in <work_dir>/agents/. Each s5
survivor needs one s6 `ID:` block: TRUE_POSITIVE at 7/10 or more becomes a finding (verified_by
["s6"]), under 7/10 a LOW_CONFIDENCE rejection, FALSE_POSITIVE a FALSE_POSITIVE rejection with
sink_ref and cited_file_hashes. A missing, repeated, shared, conflicting or unparsable block
assembles nothing: the id is printed as `re-dispatch: <ids>`, the replies it was listed over stop
counting for it (<work_dir>/s6-superseded.json) and no output is written. A survivor named in
--s6-failed that still has no verdict becomes a LOW_CONFIDENCE rejection at s6 with a truncation
note instead. Records s5 restored whole go into findings[] as they are, a history-only one re-hashed
at its commit (its hashes kept when that commit is gone). Fix-check results: s5's `fixchecked` records enter findings[] (verified_by ["fix-check"]) for s10, its `fixed` entries
({id, title, reason}) go to run.fixed, and a survivor carrying fix_check that s6 confirms keeps it (overridden when s5 listed it
in `overridden`) while an s6 rejection puts its prior id (s5's `moved` maps a moved one back) in
run.fixed. A restored record whose fix_check has no `run` was carried by this run's fix-check; s5's
`fixcheck_failed` ids add a truncation note, and its `fixcheck_unanswered` ids stop the assembly
(exit 2); its `positive_controls` (an incremental run's unchanged prior controls) join the s4 ones.
<work_dir>/ledger-totals.json (ledger.py update), when present, fills coverage.deep_dived_total,
attack_surface_total and files_examined (distinct in-scope files the s4 agents read; else their own counts summed).

s7.json is [{"survivor": id, "collapsed": [id, ...]}], applied per references/reporting.md (s7);
s8.json lists the chains, each with ordered `steps` (finding ids), or is
{"chains": [...], "drop_positive_controls": [title, ...]} to drop s4 controls s8 found not to
hold; coverage.json holds
chunks_planned, chunks_completed, lenses_run, lenses_skipped and truncation_notes; s5's failed s4
agents add a truncation note. Only a valid document is written, and writing it deletes
<work_dir>/s10-applied.json.

Exit: 0 | 1 the document fails validation, nothing written | 2 bad input or arguments | 3 ids await re-dispatch.
"""
import argparse
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from apply_s10 import LEDGER as S10_LEDGER, SCHEMA, _errors, _load, _rehash, _work, blocks, write_json  # noqa: E402
from finding_id import chain_id  # noqa: E402
from prefilter import FAILED, _int  # noqa: E402

LEDGER = "s6-superseded.json"
MIN_CONFIDENCE = 7
S6_FAILED = "s6 could not verify (dispatch failed twice)"
VERDICT = re.compile(r"VERDICT:\s*(TRUE_POSITIVE|FALSE_POSITIVE)\s*\(confidence:\s*([0-9]+(?:\.[0-9]+)?)\s*/\s*10\s*\)"
                     r"\s*(?:[—–-]+\s*)?(.*)")
CVSS = re.compile(r"CVSS:3\.1/AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/C:[NLH]/I:[NLH]/A:[NLH]")
CONTROL = ("title", "description", "file_refs")


class Pending(Exception):
    """Survivor ids that need their s6 block re-dispatched."""

    def __init__(self, ids):
        super().__init__("re-dispatch: " + " ".join(ids))
        self.ids = ids


def parse_s6(text):
    """{id: {verdict, confidence, reason, cvss}} per `ID:` block of one s6 reply (its last `VERDICT:` line); None for a
    repeated, shared or unparsable block."""
    out = {}
    for fid, lines in blocks(text).items():
        last = [s for s in lines or [] if s.startswith("VERDICT:")][-1:]
        v = VERDICT.fullmatch(last[0]) if last else None
        c = [CVSS.search(s) for s in lines or [] if s.startswith("CVSS:")]
        ok = v and len(c) == 1 and c[0] and float(v.group(2)) <= 10
        out[fid] = {"verdict": v.group(1), "confidence": float(v.group(2)),
                    "reason": v.group(3).strip(), "cvss": c[0].group(0)} if ok else None
    return out


def _agents(work_dir):
    """(the parsed s4 results, {agent file: s6 reply text}) in <work_dir>/agents/."""
    s4, s6 = [], {}
    adir = os.path.join(work_dir, "agents")
    for name in sorted(os.listdir(adir)) if os.path.isdir(adir) else []:
        try:
            rec = _load(os.path.join(adir, name)) if name.endswith(".json") else None
        except (OSError, ValueError, RecursionError):
            continue
        if not isinstance(rec, dict):
            continue
        res = rec.get("result")
        if rec.get("type") == "security-scan:s4" and rec.get("status") not in FAILED \
                and isinstance(res, dict) and isinstance(res.get("candidates"), list):
            s4.append(res)
        elif rec.get("type") == "security-scan:s6" and isinstance(rec.get("text"), str):
            s6[name] = rec["text"]
    return s4, s6


def _verdicts(work_dir, ids, replies, failed=frozenset()):
    """{id: its one s6 verdict, None for an undecided id in failed}; Pending, after superseding the replies each other undecided id was listed over."""
    superseded = _work(work_dir, LEDGER, {})
    mentions = {}
    for name, text in replies.items():
        for fid, parsed in parse_s6(text).items():
            mentions.setdefault(fid, []).append((name, parsed))
    out, pending = {}, []
    for fid in ids:
        live = {json.dumps(p, sort_keys=True) for name, p in mentions.get(fid, [])
                if name not in superseded.get(fid, [])}
        if len(live) == 1 and "null" not in live:
            out[fid] = json.loads(live.pop())
        elif fid in failed:
            out[fid] = None
        else:
            pending.append(fid)
            superseded[fid] = sorted(name for name, _ in mentions.get(fid, []))
    if pending:
        with open(os.path.join(work_dir, LEDGER), "w", encoding="utf-8") as fh:
            json.dump(superseded, fh, indent=2)
        raise Pending(pending)
    return out


def _hash(f, target):
    """Fill f's cited_file_hashes; ValueError naming its id when a cited file cannot be hashed, unless f is a
    history finding that keeps the hashes it has."""
    err = _rehash(f, target)
    # a history rewrite or a fresh clone can drop the commit object; the hashes taken there still stand
    if err and not (f.get("commit") and f.get("cited_file_hashes")):
        raise ValueError("%s: cited_file_hashes: %s" % (f["id"], err))


def _rejection(rec, code, reason, cvss, duplicate_of=None):
    return {"id": rec["id"], "title": rec["title"], "file": rec["file"], "line_start": rec["line_start"],
            "reason_code": code, "reason": reason, "rejected_at_stage": "s6", "duplicate_of": duplicate_of,
            "cvss_vector": cvss}


def assemble(work_dir, run, merges, chains, positive_controls, coverage, s6_failed=(), drop_controls=()):
    """The schema 1.2 document; raises Pending when an s6 block must be re-dispatched, ValueError on bad input."""
    s5 = _load(os.path.join(work_dir, "s5.json"))
    if s5.get("fixcheck_unanswered"):
        raise ValueError("fix-check unanswered: %s (re-dispatch once, then --fixcheck-failed)"
                         % " ".join(s5["fixcheck_unanswered"]))
    prep = _load(os.path.join(work_dir, "scan-prep.json"))
    s4, replies = _agents(work_dir)
    survivors, restored = s5["survivors"], s5["restored"]
    unknown = sorted(set(s6_failed) - {s["id"] for s in survivors})
    if unknown:
        raise ValueError("--s6-failed: not an s5 survivor: %s" % " ".join(unknown))
    verdicts = _verdicts(work_dir, [s["id"] for s in survivors], replies, frozenset(s6_failed))
    target = run["target_path"]

    fixchecked, overridden = s5.get("fixchecked", []), set(s5.get("overridden", []))
    findings, rejected, gave_up, fixed = [], list(s5["rejected"]), [], list(s5.get("fixed", []))
    for s in survivors:
        v = verdicts[s["id"]]
        fc = s.get("fix_check")
        # s6 rejecting a gap's path or an s4 re-find leaves the prior id fixed
        if fc and v is not None and (v["verdict"] == "FALSE_POSITIVE" or v["confidence"] < MIN_CONFIDENCE):
            fixed.append({"id": s5.get("moved", {}).get(s["id"], s["id"]), "title": s["title"], "reason": fc["reason"]})
        if v is None:
            rejected.append(_rejection(s, "LOW_CONFIDENCE", S6_FAILED, None))
            gave_up.append(s["id"])
        elif v["verdict"] == "FALSE_POSITIVE":
            r = _rejection(s, "FALSE_POSITIVE", v["reason"], v["cvss"])
            if "sink_ref" in s:
                r["sink_ref"] = s["sink_ref"]
            _hash(s, target)
            r["cited_file_hashes"] = s["cited_file_hashes"]
            rejected.append(r)
        elif v["confidence"] < MIN_CONFIDENCE:
            rejected.append(_rejection(s, "LOW_CONFIDENCE", "s6 confidence %g/10: %s" % (v["confidence"], v["reason"]),
                                       v["cvss"]))
        else:
            f = dict(s, cvss_vector=v["cvss"], also_seen_at=[],
                     verification={"verdict": "TRUE_POSITIVE", "verified_by": ["fix-check", "s6"] if fc else ["s6"],
                                   "corrections": []})
            if fc:
                f["fix_check"] = dict(fc, run=run["n"], overridden=s["id"] in overridden)
            f.setdefault("cwe", None)
            f.setdefault("status", "new")
            f.setdefault("first_seen_run", run["n"])
            findings.append(f)
    findings += [dict(r, fix_check=dict(r["fix_check"], run=run["n"]),
                      verification={"verdict": "TRUE_POSITIVE", "verified_by": ["fix-check"], "corrections": []})
                 for r in fixchecked]
    for r in restored:  # an unchanged inconclusive finding carried with this run's fix-check
        if isinstance(r.get("fix_check"), dict) and "run" not in r["fix_check"]:
            r["fix_check"] = dict(r["fix_check"], run=run["n"])
    verified = len(findings) + len(restored)
    findings += restored

    # s7 (references/reporting.md): collapsed ids alias their survivor
    by_id = {f["id"]: f for f in findings}
    was_restored = {r["id"] for r in restored}
    alias, grown = {}, set()
    notes = ["s4: no result from %s" % ", ".join(s5["failed_agents"])] if s5["failed_agents"] else []
    notes += list(s5.get("notes") or [])
    notes += ["s4: held back: %s" % r["held_back"].strip() for r in s4
              if isinstance(r.get("held_back"), str) and r["held_back"].strip()]
    if gave_up:
        notes.append("s6: could not verify %s (dispatch failed twice)" % ", ".join(gave_up))
    if s5.get("failed_fixcheck"):
        notes.append("fix-check: no result from %s" % ", ".join(s5["failed_fixcheck"]))
    if s5.get("fixcheck_failed"):
        notes.append("fix-check: could not check %s (dispatch failed twice)" % ", ".join(s5["fixcheck_failed"]))

    def resolve(i):
        while i in alias:
            i = alias[i]
        return i

    for m in merges:
        ids = list(dict.fromkeys(resolve(i) for i in [m["survivor"]] + list(m["collapsed"])))
        for i in ids:
            if i not in by_id:
                raise ValueError("s7: %s is not a finding" % i)
        known = [i for i in ids if by_id[i].get("status", "new") != "new"]
        keep = by_id[ids[0] if not known or ids[0] in known else known[0]]
        for i in ids:
            if i == keep["id"]:
                continue
            c = by_id.pop(i)
            alias[i] = keep["id"]
            rejected.append(_rejection(c, "DUPLICATE_OF", "s7: same defect as %s" % keep["id"], c["cvss_vector"],
                                       keep["id"]))
            for loc in [c.get("sink_ref")] + c["also_seen_at"]:
                if loc is not None and loc == keep.get("sink_ref"):
                    if keep["id"] in was_restored:
                        notes.append("s7: %s collapsed into restored %s at the same location %s"
                                     % (i, keep["id"], loc))
                elif loc not in keep["also_seen_at"]:
                    keep["also_seen_at"].append(loc)
                    grown.add(keep["id"])
    findings = [f for f in findings if f["id"] in by_id]
    for f in findings:
        # prefilter may have re-pinned a restored history finding to another commit
        if f["id"] not in was_restored or f["id"] in grown or f.get("commit"):
            _hash(f, target)
    for r in rejected:
        r["duplicate_of"] = resolve(r["duplicate_of"])

    out_chains = []
    for ch in chains:
        steps = list(dict.fromkeys(resolve(s) for s in ch["steps"]))
        out_chains.append(dict(ch, id=chain_id(steps), steps=steps))

    controls = {}
    for c in [c for res in s4 for c in res.get("positive_controls") or []] + list(positive_controls) \
            + list(s5.get("positive_controls") or []):
        if isinstance(c, dict):
            c = {k: c[k] for k in CONTROL if k in c}  # drops the capture hook's "masked" flag
            controls.setdefault(json.dumps(c, sort_keys=True), c)
    if not all(isinstance(t, str) for t in drop_controls):
        raise ValueError("s8: drop_positive_controls must list titles")
    missing = sorted(set(drop_controls) - {c.get("title") for c in controls.values()})
    if missing:
        raise ValueError("s8: drop_positive_controls names no control: %s" % ", ".join(missing))
    controls = {k: c for k, c in controls.items() if c.get("title") not in drop_controls}

    cov = dict(coverage)
    cov.update(truncation_notes=coverage["truncation_notes"] + notes,
               files_in_scope=len(prep["files"]),
               files_examined=sum(r["files_examined"] for r in s4 if _int(r.get("files_examined"))),
               stage_counts={"raw": sum(isinstance(c, dict) for r in s4 for c in r["candidates"]),
                             "filtered": len(survivors) + len(restored) + len(fixchecked), "verified": verified,
                             "deduped": len(findings), "s10_skipped_unchanged": 0})
    totals = _work(work_dir, "ledger-totals.json", {})
    cov.update((k, totals[k]) for k in ("deep_dived_total", "attack_surface_total", "files_examined") if k in totals)
    cov.setdefault("deep_dived_total", None)
    cov.setdefault("attack_surface_total", None)
    run = dict(run)
    run["fixed"] = sorted({f["id"]: f for f in fixed}.values(), key=lambda f: f["id"])
    run.setdefault("apparently_fixed", [])
    return {"schema_version": "1.2", "run": run, "findings": findings, "rejected": rejected, "chains": out_chains,
            "positive_controls": list(controls.values()), "coverage": cov}


def main(argv):
    ap = argparse.ArgumentParser(prog="assemble_findings.py")
    ap.add_argument("work_dir")
    for flag in ("--run", "--s7", "--s8", "--coverage", "--out"):
        ap.add_argument(flag, required=True)
    ap.add_argument("--s6-failed", default="")
    a = ap.parse_args(argv)
    # a narrow stdout (cp1252 on a Windows pipe) cannot carry arbitrary ids or paths
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    try:
        s8 = _load(a.s8)
        chains, drop = (s8.get("chains"), s8.get("drop_positive_controls", [])) if isinstance(s8, dict) else (s8, [])
        if not isinstance(chains, list) or not isinstance(drop, list):
            raise ValueError("s8.json: chains and drop_positive_controls must be lists")
        doc = assemble(a.work_dir, _load(a.run), _load(a.s7), chains, [], _load(a.coverage),
                       [i for i in a.s6_failed.split(",") if i], drop)
        errs = _errors(doc, _load(SCHEMA))
        if not errs:
            os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
            # apply_s10's ledger describes the previous document, never this one
            write_json(a.out, doc, stale=os.path.join(a.work_dir, S10_LEDGER))
    except Pending as exc:
        print("re-dispatch: %s" % " ".join(exc.ids))
        return 3
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as exc:
        print("error: %r" % exc, file=sys.stderr)
        return 2
    for ptr, msg in errs:
        print("%s: %s" % (ptr or "/", msg))
    if errs:
        print("\n%d violation(s)" % len(errs))
        return 1
    print("findings %d, rejected %d, chains %d" % (len(doc["findings"]), len(doc["rejected"]), len(doc["chains"])))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
