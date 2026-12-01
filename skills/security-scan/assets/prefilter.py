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
# what a fix-check may refresh: never the cwe its id derives from, nor a history secret's pin
REFRESH = (KEEP - BOOK - {"cwe", "commit", "secret_hash8"}) | {"also_seen_at"}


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
        cands += [dict(c, agent=agent) for c in res["candidates"] if isinstance(c, dict)]
    return cands, failed


def _rej(c, code, reason):
    # id and duplicate_of are filled by finalize_rejected; _c keeps the source record
    ls = c.get("line_start")
    return {"id": None, "title": c.get("title", ""), "file": c.get("file", ""),
            "line_start": ls if isinstance(ls, int) and ls >= 1 else 1,
            "reason_code": code, "reason": reason, "rejected_at_stage": "s5",
            "duplicate_of": None, "cvss_vector": None, "_c": c}


def _score(c):
    s = (c.get("confidence") or {}).get("score")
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
    return None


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


def assign_ids(kept):
    """Set id on each record in place; shared ids ordered by sink_ref line, ties by input order."""
    seen = {}
    for c in sorted(kept, key=lambda c: _line(c.get("sink_ref"))):
        base = _base_id(c)
        seen[base] = seen.get(base, 0) + 1
        c["id"] = base if seen[base] == 1 else "%s-%d" % (base, seen[base])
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
    return out


def _restore(rec):
    """The prior record whole, status carried, every credential value [REDACTED]."""
    return dict(mask_record(rec)[0], status="carried")


def _pin_key(r):
    k = tuple(r.get(f) for f in PIN)
    return k if all(isinstance(v, str) for v in k) else None


def carry_forward(kept, prior_docs, target_root, mode):
    """cross-run.md s5: CWE pinning, the DUPLICATE_OF swap, ids, then each known-confirmed case."""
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
    assign_ids(kept)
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
    if verdict != "fixed":
        if not isinstance(rec, dict):
            return None
        rec = dict({k: v for k, v in prior.items() if k != "history_reachable"},
                   **{k: v for k, v in rec.items() if k in REFRESH})
        if _malformed(rec) or not isinstance(rec.get("also_seen_at", []), list):
            return None
        info = files.get(rec["file"])
        if not rec.get("commit") and (info is None or rec["line_end"] > info.get("lines", 0)
                                      or any(p not in files for p in _cites(rec))):
            return None
    else:
        rec = None
    return mask_record({"id": fid, "verdict": verdict, "reason": item["reason"], "record": rec})[0]


def load_checks(work_dir, files):
    """(fix-check results, each record completed from its bundle's; fix-check agents that failed or broke the brief)."""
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
    return list(checks.values()), failed


def _new_id(ch):
    """The id a check's record holds: the check's own, or the base id of a sink that moved."""
    base = _base_id(ch["record"]) if ch["record"] is not None else None
    return ch["id"] if base in (None, ch["id"].split("-")[0]) else base


def _claims(checks):
    """({id: record} the fix-checks keep open, {id: check} they close); a gap at another sink closes its id."""
    held, closed = {}, {}
    for ch in sorted(checks, key=lambda ch: _new_id(ch) != ch["id"]):  # an unmoved record keeps its id
        nid = _new_id(ch)
        if ch["verdict"] == "fixed" or ch["verdict"] == "gap" and nid != ch["id"]:
            closed[ch["id"]] = ch
        elif nid not in held:
            rec = dict(ch["record"], id=nid, status="carried",
                       fix_check={"verdict": ch["verdict"], "overridden": False, "reason": ch["reason"]})
            if nid != ch["id"]:
                rec["moved_from"] = ch["id"]
            held[nid] = rec
    for i in held:
        closed.pop(i, None)
    return held, closed


def merge_fix_checks(kept, checks):
    """Spec item 11's precedence: a fix-check result and an s4 record with the same id are one finding."""
    held, closed = _claims(checks)
    out = {"to_s6": [], "to_s10": [], "fixed": [], "overridden": [], "dropped": []}
    for rec in held.values():
        out["to_s6" if rec["fix_check"]["verdict"] == "gap" else "to_s10"].append(rec)
    for c in kept:
        c = {k: v for k, v in c.items() if k not in ("fix_check", "moved_from")}  # only a fix-check sets these
        if c["id"] in held:
            out["dropped"].append(c["id"])
            continue
        if c["id"] in closed:
            c["fix_check"] = {"verdict": "fixed", "overridden": False, "reason": closed.pop(c["id"])["reason"]}
            out["overridden"].append(c["id"])
        out["to_s6"].append(c)
    out["fixed"] = sorted(closed)
    return out


def all_changed(prior_docs, target_root):
    """True when --compare lists every finding of a non-empty prior document: likely a wrong target."""
    fs = prior_docs[-1].get("findings") if prior_docs else None
    changed = _compare(prior_docs[-1], target_root) if fs else None
    return bool(changed) and changed == {f["id"] for f in fs}


def run(work_dir, target, prior_docs=(), mode="additive"):
    cands, failed = load_candidates(work_dir)
    prep = _load(os.path.join(work_dir, "scan-prep.json"))
    files = {f["path"]: f for f in prep.get("files", [])}
    checks, fc_failed = load_checks(work_dir, files)
    # a gap reaching another sink is a new candidate (spec item 11)
    cands += [{k: v for k, v in ch["record"].items() if k in KEEP - BOOK}
              for ch in checks if ch["verdict"] == "gap" and _new_id(ch) != ch["id"]]
    cands = [dict(c, seq=i) for i, c in enumerate(cands)]
    kept, rejected = apply_filters(cands, files)
    kept, rej = attach_secret_hash(kept, prep.get("history_leads", []))
    rejected += rej
    survivors, restored, rej = carry_forward(kept, prior_docs, target, mode)
    rejected += rej
    held, closed = _claims(checks)
    claimed = set(held) | set(closed)
    # a restored re-find of a checked id is the fix-check's to decide
    m = merge_fix_checks(survivors + [r for r in restored if r["id"] in claimed], checks)
    survivors, fixchecked = m["to_s6"], m["to_s10"]
    restored = [r for r in restored if r["id"] not in claimed]
    rejected = finalize_rejected(sorted(rejected, key=lambda r: r["_c"]["seq"]), survivors + restored + fixchecked)
    for s in survivors:
        for k in set(s) - KEEP:
            del s[k]
    groups = group_for_s6(survivors)
    sdir = _fresh_dir(os.path.join(work_dir, "s6"))
    for k, g in enumerate(groups, 1):
        with open(os.path.join(sdir, "group-%d.json" % k), "w", encoding="utf-8") as fh:
            json.dump(g, fh, indent=2)
    out = {"survivors": survivors, "rejected": rejected, "restored": restored, "fixchecked": fixchecked,
           "fixed": m["fixed"], "overridden": m["overridden"], "dropped": m["dropped"],
           "groups": [[c["id"] for c in g] for g in groups], "failed_agents": failed, "failed_fixcheck": fc_failed}
    with open(os.path.join(work_dir, "s5.json"), "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=2)
    # s10 may skip a whole restore only when the tree equals the prior run's (cross-run.md s5)
    last = prior_docs[-1].get("run") if prior_docs else None
    last = last if isinstance(last, dict) else {}
    same_tree = prep.get("commit") is not None and prep.get("commit") == last.get("commit") \
        and prep.get("dirty") is False and last.get("dirty") is False
    with open(os.path.join(work_dir, "s10-skip.json"), "w", encoding="utf-8") as fh:
        json.dump([r["id"] for r in restored] if same_tree else [], fh)
    return out


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("work_dir", nargs="?")
    ap.add_argument("--target", required=True)
    ap.add_argument("--history")
    ap.add_argument("--mode", choices=("additive", "fresh"), default="additive")
    ap.add_argument("--contested", action="store_true")
    ap.add_argument("--fixcheck", action="store_true")
    a = ap.parse_args(argv)
    docs, bad = load_history(a.history)
    if a.contested:
        if bad:
            print("unreadable history: %s" % " ".join(bad), file=sys.stderr)
        ids = contested_ids(docs, a.target) if a.mode != "fresh" else set()
        sys.stdout.write("".join(i + "\n" for i in sorted(ids)))
        return 0
    if not a.work_dir:
        ap.error("work_dir is required without --contested")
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
    out = run(a.work_dir, a.target, docs, a.mode)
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
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
