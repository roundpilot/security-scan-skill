#!/usr/bin/env python3
"""s5 pre-filter: apply SKILL.md section 5 to the s4 candidates of a work directory."""
import argparse
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from file_hash import _FINDING_ID, changed_findings  # noqa: E402
from finding_id import finding_id  # noqa: E402
from redact import mask_record  # noqa: E402

FAILED = ("unparsed", "input-not-read")
GROUP_MAX = 5
DUP_LINES = 10
KEEP = {"id", "file", "line_start", "line_end", "vuln_class", "cwe", "title", "impact",
        "description", "exploit_scenario", "preconditions", "recommendation", "code_snippet",
        "source_ref", "sink_ref", "sink_symbol", "intended_behavior", "root_cause", "lens",
        "threat_ids", "confidence", "severity", "commit", "secret_hash8", "status", "first_seen_run",
        "fix_check", "moved_from"}
RESTORABLE = ("s10", "s10-skipped-unchanged")
PIN = ("file", "sink_symbol", "sink_ref", "vuln_class")
VERDICTS = ("fixed", "still-present", "gap", "inconclusive")
# history bookkeeping a record never takes from an agent
BOOK = {"id", "status", "first_seen_run", "fix_check", "moved_from"}
# what a fix-check may refresh: never the cwe its id derives from, a history secret's pin, or the confidence s5 floors
REFRESH = (KEEP - BOOK - {"cwe", "commit", "secret_hash8", "confidence"}) | {"also_seen_at"}
# a history-only secret's citation stays the bundle's: the agent cannot open its commit
FROZEN = {"file", "line_start", "line_end", "code_snippet", "source_ref", "sink_ref", "sink_symbol", "also_seen_at"}


def _load(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def load_candidates(work_dir):
    """Return (candidates tagged with their agent id, ids of failed s4 agents)."""
    cands, failed = [], []
    adir = os.path.join(work_dir, "agents")
    for name in sorted(os.listdir(adir)) if os.path.isdir(adir) else []:
        if not name.endswith(".json"):
            continue
        agent = name[:-5]
        try:
            rec = _load(os.path.join(adir, name))
        except (OSError, ValueError):
            failed.append(agent)
            continue
        if not isinstance(rec, dict) or rec.get("type") != "security-scan:s4":
            continue
        res = rec.get("result")
        if rec.get("status") in FAILED or not isinstance(res, dict) \
                or not isinstance(res.get("candidates"), list):
            failed.append(agent)
            continue
        cands += [dict(c, agent=agent, **_slashed(c)) for c in res["candidates"] if isinstance(c, dict)]
    return cands, failed


def _repo_path(p):
    """p with forward slashes and no leading ./ (app\\x.py is app/x.py)."""
    return re.sub(r"^\./", "", p.replace("\\", "/"))


def _slashed(c):
    """c's string file, source_ref and sink_ref, and the strings of a list also_seen_at, as _repo_path gives them."""
    out = {k: _repo_path(c[k]) for k in ("file", "source_ref", "sink_ref") if isinstance(c.get(k), str)}
    if isinstance(c.get("also_seen_at"), list):
        out["also_seen_at"] = [_repo_path(x) if isinstance(x, str) else x for x in c["also_seen_at"]]
    return out


def _rej(c, code, reason):
    # id and duplicate_of are filled by finalize_rejected; _c keeps the source record
    ls, title, file = c.get("line_start"), c.get("title"), c.get("file")
    return {"id": None, "title": title if isinstance(title, str) and title else "(malformed record)",
            "file": file if isinstance(file, str) else "(unknown)",
            "line_start": ls if _int(ls) and ls >= 1 else 1,
            "reason_code": code, "reason": reason, "rejected_at_stage": "s5",
            "duplicate_of": None, "cvss_vector": None, "_c": c}


def _score(c):
    conf = c.get("confidence")
    s = conf.get("score") if isinstance(conf, dict) else None
    ok = isinstance(s, (int, float)) and not isinstance(s, bool) and s == s
    return s if ok else -1.0


def _int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def _malformed(c):
    for f in ("file", "sink_symbol", "title"):
        v = c.get(f)
        if not isinstance(v, str) or (f != "title" and not v):
            return f
    for f in ("line_start", "line_end"):
        if not _int(c.get(f)):
            return f
    if not isinstance(c.get("vuln_class"), str):
        return "vuln_class"
    # a list or dict here is unhashable where s5 keys on it
    return next((f for f in ("commit", "source_ref", "sink_ref") if not isinstance(c.get(f), (str, type(None)))), None)


def _line(ref):
    try:
        return int(str(ref).rsplit(":", 1)[1])
    except (IndexError, ValueError):
        return 0


def apply_filters(cands, scan_files):
    """TEST_PATH, HALLUCINATED_REF, LOW_CONFIDENCE; scan_files maps path -> {class, lines}."""
    kept, rejected = [], []
    for c in cands:
        bad = _malformed(c)
        if bad:
            rejected.append(_rej(c, "HALLUCINATED_REF", "malformed record: " + bad))
            continue
        info = scan_files.get(c.get("file"))
        if info is not None and info.get("class") == "test" \
                and c.get("vuln_class") != "hardcoded-credential":
            rejected.append(_rej(c, "TEST_PATH", "file is classified as test"))
        elif (info is None and not c.get("commit")) or (
                info is not None and not c.get("commit")
                and c["line_end"] > info.get("lines", 0)):
            rejected.append(_rej(c, "HALLUCINATED_REF", "cited file or line is not in the scan"))
        elif _score(c) < 0.5 or not (c.get("source_ref") or c.get("sink_ref")):
            rejected.append(_rej(c, "LOW_CONFIDENCE", "confidence below 0.5 or no refs"))
        else:
            kept.append(c)
    return kept, rejected


def attach_secret_hash(kept, leads):
    """Give each commit candidate secret_hash8 from its lead; no lead means HALLUCINATED_REF."""
    index = {(l.get("commit"), l.get("path"), l.get("line")): l for l in leads}
    out, rejected = [], []
    for c in kept:
        if not c.get("commit"):
            out.append(c)
            continue
        lead = index.get((c["commit"], c.get("file"), c.get("line_start")))
        if lead is None:
            rejected.append(_rej(c, "HALLUCINATED_REF", "no history lead matches"))
        else:
            out.append(dict(c, secret_hash8=lead["hash8"]))
    return out, rejected


def _base_id(c):
    def txt(v):
        return v if isinstance(v, str) else ""
    cwe = c.get("cwe")
    return finding_id(txt(c.get("file")), cwe if isinstance(cwe, str) else None,
                      txt(c.get("sink_symbol")))


def _nth(base, n):
    return base if n == 1 else "%s-%d" % (base, n)


def assign_ids(kept, pinned=None, notes=None):
    """Set id on each record in place; shared ids ordered by sink_ref line, ties by input order.

    pinned maps a reserved id to its (base id, sink_ref): only the record matching both takes it, or the first
    with that base when sink_ref is None. Each collision suffix given is noted in notes."""
    free = dict(pinned or {})
    taken, seen = set(free), {}
    for c in sorted(kept, key=lambda c: _line(c.get("sink_ref"))):
        base = _base_id(c)
        fid = next((i for i, key in free.items() if key == (base, c.get("sink_ref"))), None) \
            or next((i for i, key in free.items() if key == (base, None)), None)
        if fid is None:
            n = seen.get(base, 0) + 1
            while _nth(base, n) in taken:
                n += 1
            seen[base], fid = n, _nth(base, n)
            if n > 1 and notes is not None:
                notes.append("s5: collision suffix %s" % fid)
        else:
            del free[fid]
        taken.add(fid)
        c["id"] = fid
    return kept


def _swap_key(c):
    ref = c.get("sink_ref")
    return (_base_id(c), ref) if isinstance(ref, str) else None


def _dup_pass(kept, same, prefer=frozenset()):
    """A prior-record match (s5 swap) wins, then top score, then input order; losers carry _survivor."""
    order = sorted(range(len(kept)),
                   key=lambda i: (_swap_key(kept[i]) not in prefer, -_score(kept[i]), i))
    winners, rejected, lost = [], [], set()
    for i in order:
        w = next((w for w in winners if same(kept[w], kept[i])), None)
        if w is None:
            winners.append(i)
            continue
        r = _rej(kept[i], "DUPLICATE_OF", "duplicate of a higher-confidence candidate")
        r["_survivor"] = kept[w]
        rejected.append(r)
        lost.add(i)
    return [c for i, c in enumerate(kept) if i not in lost], rejected


def drop_duplicates(kept, prefer=frozenset()):
    """DUPLICATE_OF: same file, vuln_class and sink_ref, line_start within 10 lines."""
    def same(a, b):
        return (a.get("file"), a.get("vuln_class"), a.get("sink_ref")) == \
            (b.get("file"), b.get("vuln_class"), b.get("sink_ref")) \
            and a.get("sink_ref") and abs(a["line_start"] - b["line_start"]) <= DUP_LINES
    return _dup_pass(kept, same, prefer)


def collapse_same_sink(kept, prefer=frozenset()):
    """Identical (file, sink_ref, cwe) merge even across vuln_class."""
    def key(c):
        return (c.get("file"), c.get("sink_ref"), c.get("cwe"), c.get("commit"))
    return _dup_pass(kept, lambda a, b: a.get("sink_ref") and key(a) == key(b), prefer)


def finalize_rejected(rejected, survivors):
    """Number rejections after the survivors (first free suffix); resolve duplicate_of."""
    used = {s["id"] for s in survivors}
    for r in rejected:
        base = _base_id(r["_c"])
        rid, n = base, 1
        while rid in used:
            n += 1
            rid = "%s-%d" % (base, n)
        used.add(rid)
        r["id"] = rid
    by_rec = {id(r["_c"]): r for r in rejected}
    for r in rejected:
        sv = r.get("_survivor")
        while sv is not None and id(sv) in by_rec:  # survivor was itself merged away
            sv = by_rec[id(sv)].get("_survivor")
        if sv is not None:
            r["duplicate_of"] = sv["id"]
    for r in rejected:
        r.pop("_survivor", None)
        del r["_c"]
    return rejected


def group_for_s6(kept):
    """Group by (file, sink_symbol, vuln_class), at most five per group."""
    buckets = {}
    for c in kept:
        buckets.setdefault((c.get("file"), c.get("sink_symbol"), c.get("vuln_class")), []).append(c)
    return [b[i:i + GROUP_MAX] for b in buckets.values() for i in range(0, len(b), GROUP_MAX)]


def load_history(memory_dir):
    """Every run-<n>/findings.json in run order (unreadable ones as {}), and the unreadable names."""
    runs = []
    for name in os.listdir(memory_dir) if memory_dir and os.path.isdir(memory_dir) else []:
        m = re.fullmatch(r"run-([0-9]+)", name)
        if not m:
            continue
        try:
            d = _load(os.path.join(memory_dir, name, "findings.json"))
        except (OSError, ValueError, RecursionError):
            d = None
        runs.append((int(m.group(1)), name, d if isinstance(d, dict) else None))
    runs.sort(key=lambda r: r[0])
    return [d if d is not None else {} for _, _, d in runs], [n for _, n, d in runs if d is None]


def _confirmed(doc):
    """{id: record} of one prior document's TRUE_POSITIVE findings."""
    fs = doc.get("findings")
    return {f["id"]: f for f in fs if isinstance(f, dict) and isinstance(f.get("id"), str)
            and isinstance(f.get("verification"), dict)
            and f["verification"].get("verdict") == "TRUE_POSITIVE"} if isinstance(fs, list) else {}


def _rejected(doc):
    """{id: record} of one prior document's rejections."""
    rs = doc.get("rejected")
    return {r["id"]: r for r in rs if isinstance(r, dict) and isinstance(r.get("id"), str)} \
        if isinstance(rs, list) else {}


def _fixed(doc):
    """Ids one prior document's run.fixed lists."""
    listed = doc["run"].get("fixed") if isinstance(doc.get("run"), dict) else None
    return {e["id"] for e in listed if isinstance(e, dict) and isinstance(e.get("id"), str)} \
        if isinstance(listed, list) else set()


def _hashes(rec):
    """Cited (path, sha256) pairs, or None without usable evidence."""
    try:
        return frozenset((e["path"], e["sha256"]) for e in rec["cited_file_hashes"]) or None
    except (KeyError, TypeError):
        return None


def _compare(prior, target_root):
    """file_hash --compare in process: the ids it lists, or None where it exits 2."""
    fs = prior.get("findings")
    if not os.path.isdir(target_root) or not isinstance(fs, list) or not all(
            isinstance(f, dict) and isinstance(f.get("id"), str) and _FINDING_ID.fullmatch(f["id"])
            for f in fs):
        return None
    return set(changed_findings(prior, target_root))


def _side(rec, confirmed):
    """What one run says about an id: (confirmed, hashes or None where it cannot settle, sink_ref)."""
    if rec is None:
        return None
    counts = confirmed or (rec.get("reason_code") == "FALSE_POSITIVE"
                           and rec.get("rejected_at_stage") in ("s6", "s10"))
    return (confirmed, _hashes(rec) if counts else None, rec.get("sink_ref"))


def contested_ids(prior_docs, target_root):
    """Ids confirmed in one prior run and rejected in one, less those settled (cross-run.md)."""
    conf = [_confirmed(d) for d in prior_docs]
    rej = [_rejected(d) for d in prior_docs]
    fresh = max([j for j, d in enumerate(prior_docs)
                 if isinstance(d.get("run"), dict) and d["run"].get("mode") == "fresh"] or [-1])
    out = set()
    for i in set().union(*conf) & set().union(*rej):
        recs = [c.get(i) or r.get(i) for c, r in zip(conf, rej)]
        sides = [_side(x, i in c) for x, c in zip(recs, conf)]
        k = next((k for k in range(len(sides) - 1, fresh + 1, -1)
                  if sides[k] and sides[k][1] and sides[k][2] and sides[k] == sides[k - 1]), None)
        if k is None or any(s and s != sides[k] for s in sides[k + 1:]) \
                or changed_findings({"findings": [recs[k]]}, target_root):
            out.add(i)
    # an id a fix-check found fixed stays settled until a later run reports it again
    fixed_in = {}
    for j, d in enumerate(prior_docs):
        fixed_in.update((i, j) for i in _fixed(d))
    return {i for i in out if i not in fixed_in
            or any(i in conf[j] or i in rej[j] for j in range(fixed_in[i] + 1, len(prior_docs)))}


def _restore(rec):
    """The prior record whole, status carried, every credential value [REDACTED]."""
    return dict(mask_record(rec)[0], status="carried")


def _pin_key(r):
    k = tuple(r.get(f) for f in PIN)
    return k if all(isinstance(v, str) for v in k) else None


def carry_forward(kept, prior_docs, target_root, mode, pinned=None, notes=None):
    """cross-run.md s5: CWE pinning, the DUPLICATE_OF swap, ids (pinned per assign_ids), then each known-confirmed case."""
    prior_docs = [] if mode == "fresh" else list(prior_docs)
    conf = [_confirmed(d) for d in prior_docs]
    last = conf[-1] if conf else {}
    known, pins = {}, {}
    for c in conf:  # later runs overwrite earlier ones
        known.update(c)
        pins.update((_pin_key(r), r.get("cwe")) for r in c.values() if _pin_key(r))
    kept = [dict(c, cwe=pins[_pin_key(c)]) if _pin_key(c) in pins else c for c in kept]
    prefer = {(i.split("-")[0], r["sink_ref"]) for i, r in last.items()
              if isinstance(r.get("sink_ref"), str)}
    kept, rejected = drop_duplicates(kept, prefer)
    kept, rej = collapse_same_sink(kept, prefer)
    rejected += rej
    fresh = []
    assign_ids(kept, pinned, fresh)
    if notes is not None:  # a suffixed id a prior run already confirmed is no new collision
        notes += [n for n in fresh if n.rsplit(" ", 1)[1] not in known]
    contested = contested_ids(prior_docs, target_root)
    changed = _compare(prior_docs[-1], target_root) if prior_docs else None
    to_s6, restored = [], []
    for c in kept:
        hist, prior = known.get(c["id"]), last.get(c["id"])
        if hist is None:
            to_s6.append(c)
        elif c["id"] not in contested and prior is not None and changed is not None \
                and c["id"] not in changed and prior.get("sink_ref") == c.get("sink_ref") \
                and any(v in RESTORABLE for v in prior["verification"].get("verified_by") or []):
            restored.append(_restore(prior))
        else:
            # an unreadable prior run cannot show the id absent
            gone = prior is None and isinstance(prior_docs[-1].get("findings"), list)
            to_s6.append(dict(c, status="regressed" if gone else "carried",
                              first_seen_run=hist.get("first_seen_run")))
    return to_s6, restored, rejected


def _cites(rec):
    """Every path a record cites: file, source_ref, sink_ref and each also_seen_at entry."""
    refs = [rec.get("source_ref"), rec.get("sink_ref")] + list(rec.get("also_seen_at") or [])
    return [rec.get("file")] + [r.rsplit(":", 1)[0] for r in refs if isinstance(r, str) and r]


def fixcheck_targets(prior, changes, prep):
    """The prior run's confirmed findings whose cited files changed, moved or went, or all of them on a boundary change."""
    found = list(_confirmed(prior).values())
    if changes.get("boundary_changed"):
        return found
    touched = set(changes.get("changed", [])) | set(changes.get("deleted", [])) \
        | {p[0] for p in changes.get("renamed", [])}
    reach = prep.get("history_reachable") or {}
    # a history-only secret's cited copy is gone once no ref reaches its commit
    return [f for f in found if touched & set(_cites(f)) or (f.get("commit") and reach.get(f["id"]) is False)]


def _fresh_dir(path):
    """Create path and remove the group bundles an earlier pass left in it."""
    os.makedirs(path, exist_ok=True)
    for old in os.listdir(path):
        if old.startswith("group-") and old.endswith(".json"):
            os.remove(os.path.join(path, old))
    return path


def fixcheck_bundles(findings, prep, work_dir):
    """Write fixcheck/group-<k>.json, five or fewer findings of one file each; return a `group-<k>: <ids>` line per bundle."""
    reach = prep.get("history_reachable") or {}
    by_file = {}
    for f in findings:
        rec = mask_record(f)[0]
        if rec.get("commit"):
            rec["history_reachable"] = reach.get(rec["id"])  # the agent cannot run git
        by_file.setdefault(rec.get("file"), []).append(rec)
    groups = [g[i:i + GROUP_MAX] for g in by_file.values() for i in range(0, len(g), GROUP_MAX)]
    fdir = _fresh_dir(os.path.join(work_dir, "fixcheck"))
    smap = os.path.join(os.path.abspath(work_dir), "survey-map.md")
    for k, g in enumerate(groups, 1):
        with open(os.path.join(fdir, "group-%d.json" % k), "w", encoding="utf-8") as fh:
            json.dump({"survey_map": smap, "findings": g}, fh, indent=2)
    return ["group-%d: %s" % (k, " ".join(r["id"] for r in g)) for k, g in enumerate(groups, 1)]


def _check(item, sent, files):
    """One fix-check entry, its record completed from the bundle's; None when it breaks the brief."""
    if not isinstance(item, dict) or item.get("verdict") not in VERDICTS or not isinstance(item.get("reason"), str):
        return None
    fid, verdict, rec = item.get("id"), item["verdict"], item.get("record")
    prior = sent.get(fid) if isinstance(fid, str) else None
    if prior is None or prior.get("commit") and (
            verdict not in ("fixed", "inconclusive")
            or verdict == "fixed" and prior.get("history_reachable") is not False):
        return None
    prior = {k: v for k, v in prior.items() if k != "history_reachable"}
    if verdict != "fixed":
        if not isinstance(rec, dict):
            return None
        rec = dict(rec, **_slashed(rec))
        fields = REFRESH - FROZEN if prior.get("commit") else REFRESH
        rec = dict(prior, **{k: v for k, v in rec.items() if k in fields})
        if _malformed(rec) or not isinstance(rec.get("also_seen_at", []), list):
            return None
        info = files.get(rec["file"])
        if not rec.get("commit") and (info is None or rec["line_end"] > info.get("lines", 0)
                                      or any(p not in files for p in _cites(rec))):
            return None
    else:
        rec = None
    return mask_record({"id": fid, "verdict": verdict, "reason": item["reason"], "record": rec, "prior": prior})[0]


def load_checks(work_dir, files):
    """(fix-check results, each record completed from its bundle's `prior`; fix-check agents that failed or broke
    the brief; {id: record} of every bundled finding)."""
    sent, groups = {}, []
    fdir = os.path.join(work_dir, "fixcheck")
    for name in sorted(os.listdir(fdir)) if os.path.isdir(fdir) else []:
        if name.startswith("group-") and name.endswith(".json"):
            recs = _load(os.path.join(fdir, name))["findings"]
            sent.update((r["id"], r) for r in recs)
            groups.append({r["id"] for r in recs})
    checks, failed = {}, []
    adir = os.path.join(work_dir, "agents")
    for name in sorted(os.listdir(adir)) if os.path.isdir(adir) else []:
        try:
            rec = _load(os.path.join(adir, name)) if name.endswith(".json") else None
        except (OSError, ValueError):
            continue  # load_candidates lists an unreadable capture
        if not isinstance(rec, dict) or rec.get("type") != "security-scan:fix-check":
            continue
        res = rec.get("result")
        items = res.get("checks") if rec.get("status") not in FAILED and isinstance(res, dict) else None
        got = [_check(i, sent, files) for i in items] if isinstance(items, list) else [None]
        ids = [c["id"] for c in got if c]
        # a reply answers exactly one bundle, each id once
        if None in got or len(set(ids)) != len(ids) or set(ids) not in groups:
            failed.append(name[:-5])
        else:
            checks.update((c["id"], c) for c in got)
    return list(checks.values()), failed, sent


def incremental_plan(prior_docs, target_root, changes, bundled, failed, files):
    """Incremental mode: ({id: record} carried whole without an s4 re-find, {id: record} of contested ids for one
    s6 each, ids s10 may skip). Every open finding of the last run that is in no fix-check bundle and not
    re-checked is carried, plus those whose fix-check failed twice; only the provably unchanged ones (cited
    files by --compare, no boundary change) may skip s10."""
    if not prior_docs:
        return {}, {}, []
    conf = [_confirmed(d) for d in prior_docs]
    last, known = conf[-1], {}
    for c in conf:  # later runs overwrite earlier ones
        known.update(c)
    gone = isinstance(prior_docs[-1].get("findings"), list)
    # s6 cannot judge a record citing a file that left the scope; a history secret's file may be gone at HEAD
    recheck = {i: dict(_restore(known[i]), status="regressed" if gone and i not in last else "carried")
               for i in sorted(contested_ids(prior_docs, target_root) - set(bundled))
               if i in known and (known[i].get("commit") or all(p in files for p in _cites(known[i])))}
    carry = {i: _restore(r) for i, r in last.items() if i in failed or (i not in bundled and i not in recheck)}
    changed = _compare(prior_docs[-1], target_root)
    same = changed is not None and not changes.get("boundary_changed")
    skip = [i for i in carry if same and i not in changed and i not in failed
            and any(v in RESTORABLE for v in last[i]["verification"].get("verified_by") or [])]
    return carry, recheck, skip


def kept_controls(prior, changes):
    """The prior run's positive controls whose file_refs paths did not change, go or move."""
    touched = set(changes.get("changed", [])) | set(changes.get("deleted", [])) \
        | {p[0] for p in changes.get("renamed", [])}
    ctl = prior.get("positive_controls")
    return [c for c in ctl if isinstance(c, dict) and not touched & {
        re.sub(r":[0-9]+(-[0-9]+)?$", "", r) for r in c.get("file_refs") or [] if isinstance(r, str)}] \
        if isinstance(ctl, list) else []


def _new_id(ch):
    """The base id a check's record derives when its sink moved (file or function), else the check's own id."""
    rec = None if ch.get("unchanged") else ch["record"]
    base = _base_id(rec) if rec is not None else None
    return ch["id"] if base in (None, ch["id"].split("-")[0]) else base


def _claims(checks, reserved=()):
    """({id: (check, record)} the fix-checks keep open, {id: check} they found fixed).

    A moved record takes its new id, or the next free suffix of it after every checked and reserved (carried or
    re-checked) id, and links back with moved_from; an inconclusive one whose cited files are unchanged
    (`unchanged`) carries forward as it was."""
    taken = {ch["id"] for ch in checks} | set(reserved)
    held, closed = {}, {}
    for ch in sorted(checks, key=lambda ch: _new_id(ch) != ch["id"]):  # unmoved records keep their ids first
        if ch["verdict"] == "fixed":
            closed[ch["id"]] = ch
            continue
        base, n = _new_id(ch), 1
        while base != ch["id"] and _nth(base, n) in taken:
            n += 1
        nid = _nth(base, n)
        taken.add(nid)
        if ch.get("unchanged"):
            rec = _restore(ch["prior"])
            ver = rec["verification"]
            rec["verification"] = dict(ver, verified_by=list(dict.fromkeys(list(ver.get("verified_by") or [])
                                                                           + ["fix-check"])))
        else:
            rec = dict(ch["record"], id=nid, status="carried")
            if nid != ch["id"]:
                rec["moved_from"] = ch["id"]
        rec["fix_check"] = {"verdict": ch["verdict"], "overridden": False, "reason": ch["reason"]}
        held[nid] = (ch, rec)
    return held, closed


def merge_fix_checks(kept, checks, reserved=()):
    """Spec item 11's precedence: a fix-check result and the s4 record paired with its id are one finding."""
    held, closed = _claims(checks, reserved)
    out = {"to_s6": [], "to_s10": [], "carried": [], "fixed": [], "overridden": [], "dropped": [], "moved": {}}
    for nid, (ch, rec) in held.items():
        out["to_s6" if ch["verdict"] == "gap" else "carried" if ch.get("unchanged") else "to_s10"].append(rec)
        if nid != ch["id"]:
            out["moved"][nid] = ch["id"]
    for c in kept:
        c = {k: v for k, v in c.items() if k not in ("fix_check", "moved_from")}  # only a fix-check sets these
        if c["id"] in held:
            out["dropped"].append(c["id"])
            continue
        if c["id"] in closed:
            c["fix_check"] = {"verdict": "fixed", "overridden": False, "reason": closed.pop(c["id"])["reason"]}
            out["overridden"].append(c["id"])
        out["to_s6"].append(c)
    out["fixed"] = [{"id": i, "title": (closed[i].get("prior") or {}).get("title", ""), "reason": closed[i]["reason"]}
                    for i in sorted(closed)]
    return out


def all_changed(prior_docs, target_root):
    """True when --compare lists every finding of a non-empty prior document: likely a wrong target."""
    fs = prior_docs[-1].get("findings") if prior_docs else None
    changed = _compare(prior_docs[-1], target_root) if fs else None
    return bool(changed) and changed == {f["id"] for f in fs}


def run(work_dir, target, prior_docs=(), mode="additive", fixcheck_failed=()):
    cands, failed = load_candidates(work_dir)
    cands = [dict(c, seq=i) for i, c in enumerate(cands)]
    prep = _load(os.path.join(work_dir, "scan-prep.json"))
    files = {f["path"]: f for f in prep.get("files", [])}
    checks, fc_failed, sent = load_checks(work_dir, files)
    unknown = sorted(set(fixcheck_failed) - set(sent))
    if unknown:
        raise ValueError("--fixcheck-failed: not in a fix-check bundle: %s" % " ".join(unknown))
    answered = {ch["id"] for ch in checks}
    fc_gave_up = sorted(set(fixcheck_failed) - answered)
    for ch in checks:  # spec item 11: inconclusive is refreshed for s10 only when its cited files changed
        ch["unchanged"] = ch["verdict"] == "inconclusive" and not changed_findings({"findings": [ch["prior"]]}, target)
    carry, recheck, inc_skip, controls = {}, {}, [], []
    if mode == "incremental":
        changes = _load(os.path.join(work_dir, "changes.json"))
        carry, recheck, inc_skip = incremental_plan(prior_docs, target, changes, sent, set(fc_gave_up), files)
        controls = kept_controls(prior_docs[-1], changes) if prior_docs else []
    held, closed = _claims(checks, set(carry) | set(recheck))
    # every fix-check id is reserved; only the s4 candidate at its base id and sink_ref takes it
    pins = {i: (i.split("-")[0], rec.get("sink_ref")) for i, (_, rec) in held.items()}
    last_ids = (set(_confirmed(prior_docs[-1])) if prior_docs and mode != "fresh" else set()) | set(recheck)
    for i, ch in closed.items():
        # fix-checks run on changed files, so a re-find's line has usually moved: without a sibling, base alone pairs
        siblings = any(j != i and j.split("-")[0] == i.split("-")[0] for j in last_ids)
        pins[i] = (i.split("-")[0], ch["prior"].get("sink_ref") if siblings else None)
    # carried and contested ids are reserved the same way, so an s4 re-find pairs with them
    reserve = dict(pins)
    reserve.update((i, (i.split("-")[0], r.get("sink_ref"))) for i, r in list(carry.items()) + list(recheck.items()))
    kept, rejected = apply_filters(cands, files)
    kept, rej = attach_secret_hash(kept, prep.get("history_leads", []))
    rejected += rej
    notes = []
    survivors, restored, rej = carry_forward(kept, prior_docs, target, mode, reserve, notes)
    rejected += rej
    refound = sorted(c["id"] for c in survivors + restored if c["id"] in carry)
    survivors = [c for c in survivors if c["id"] not in carry]
    restored = [r for r in restored if r["id"] not in carry]
    refind = {c["id"] for c in survivors}
    survivors += [r for i, r in recheck.items() if i not in refind]
    # a restored re-find of a checked id is the fix-check's to decide
    m = merge_fix_checks(survivors + [r for r in restored if r["id"] in pins], checks, set(carry) | set(recheck))
    notes += ["s5: collision suffix %s" % i for i in m["moved"] if "-" in i]
    restored = [r for r in restored if r["id"] not in pins] + m["carried"] + list(carry.values())
    # a fix-check record meets the s5 confidence floor like any candidate (s4 ones already have)
    survivors, fixchecked = ([r for r in m[k] if _score(r) >= 0.5] for k in ("to_s6", "to_s10"))
    low = [r for r in m["to_s6"] + m["to_s10"] if _score(r) < 0.5]
    repin = prep.get("history_repin") or {}
    for r in survivors + restored + fixchecked:  # scan_prep found the secret only under another commit
        if r.get("commit") and r.get("id") in repin:
            r["commit"] = repin[r["id"]]
    rejected = finalize_rejected(sorted(rejected, key=lambda r: r["_c"]["seq"]),
                                 survivors + restored + fixchecked + low)
    rejected += [dict({k: v for k, v in _rej(r, "LOW_CONFIDENCE", "confidence below 0.5 or malformed").items()
                       if k != "_c"}, id=r["id"]) for r in low]
    for s in survivors:
        for k in set(s) - KEEP:
            del s[k]
    groups = group_for_s6(survivors)
    sdir = _fresh_dir(os.path.join(work_dir, "s6"))
    for k, g in enumerate(groups, 1):
        with open(os.path.join(sdir, "group-%d.json" % k), "w", encoding="utf-8") as fh:
            json.dump(g, fh, indent=2)
    out = {"survivors": survivors, "rejected": rejected, "restored": restored, "fixchecked": fixchecked,
           "fixed": m["fixed"], "overridden": m["overridden"], "dropped": m["dropped"], "refound": refound,
           "moved": m["moved"], "groups": [[c["id"] for c in g] for g in groups], "failed_agents": failed,
           "failed_fixcheck": fc_failed, "fixcheck_failed": fc_gave_up,
           "fixcheck_unanswered": sorted(set(sent) - answered - set(fc_gave_up)), "positive_controls": controls,
           "notes": notes}
    with open(os.path.join(work_dir, "s5.json"), "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=2)
    # s10 may skip a whole restore only when the tree is unchanged (cross-run.md s5 and §Incremental mode)
    last = prior_docs[-1].get("run") if prior_docs else None
    last = last if isinstance(last, dict) else {}
    same_tree = prep.get("commit") is not None and prep.get("commit") == last.get("commit") \
        and prep.get("dirty") is False and last.get("dirty") is False
    with open(os.path.join(work_dir, "s10-skip.json"), "w", encoding="utf-8") as fh:
        json.dump(inc_skip if mode == "incremental" else [r["id"] for r in restored] if same_tree else [], fh)
    return out


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("work_dir", nargs="?")
    ap.add_argument("--target", required=True)
    ap.add_argument("--history")
    ap.add_argument("--mode", choices=("additive", "fresh", "incremental"), default="additive")
    ap.add_argument("--contested", action="store_true")
    ap.add_argument("--fixcheck", action="store_true")
    ap.add_argument("--fixcheck-failed", default="")
    a = ap.parse_args(argv)
    docs, bad = load_history(a.history)
    if a.mode == "incremental" and docs and not docs[-1]:
        # nothing can be carried from a run that cannot be read
        print("incremental: the last run is unreadable, running additive", file=sys.stderr)
        a.mode = "additive"
    if a.contested:
        if bad:
            print("unreadable history: %s" % " ".join(bad), file=sys.stderr)
        ids = contested_ids(docs, a.target) if a.mode != "fresh" else set()
        sys.stdout.write("".join(i + "\n" for i in sorted(ids)))
        return 0
    if not a.work_dir:
        ap.error("work_dir is required without --contested")
    if (a.mode == "incremental" or a.fixcheck) and not os.path.isfile(os.path.join(a.work_dir, "changes.json")):
        ap.error("--mode incremental and --fixcheck need <work_dir>/changes.json from ledger.py diff")
    print("history: %d runs" % (len(docs) - len(bad)))
    if bad:
        print("unreadable history: %s" % " ".join(bad))
    if a.fixcheck:
        prep = _load(os.path.join(a.work_dir, "scan-prep.json"))
        prior = docs[-1] if docs and a.mode != "fresh" else {}
        targets = fixcheck_targets(prior, _load(os.path.join(a.work_dir, "changes.json")), prep)
        for line in fixcheck_bundles(targets, prep, a.work_dir):
            print(line)
        return 0
    try:
        out = run(a.work_dir, a.target, docs, a.mode, [i for i in a.fixcheck_failed.split(",") if i])
    except ValueError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2
    if a.mode != "fresh" and all_changed(docs, a.target):
        print("compare: every prior finding changed; check --target")
    print("survivors %d, rejected %d, restored %d" % (
        len(out["survivors"]), len(out["rejected"]), len(out["restored"])))
    for k, g in enumerate(out["groups"], 1):
        print("group-%d: %s" % (k, " ".join(g)))
    if out["failed_agents"]:
        print("failed agents: %s" % " ".join(out["failed_agents"]))
    if any(out[k] for k in ("fixchecked", "fixed", "overridden", "dropped")):
        print("fix-checks: to s10 %d, fixed %d, overridden %d, s4 duplicates dropped %d" % tuple(
            len(out[k]) for k in ("fixchecked", "fixed", "overridden", "dropped")))
    if out["failed_fixcheck"]:
        print("failed fix-check agents: %s" % " ".join(out["failed_fixcheck"]))
    if out["fixcheck_unanswered"]:
        print("fix-check unanswered: %s" % " ".join(out["fixcheck_unanswered"]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
