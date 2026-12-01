#!/usr/bin/env python3
"""s5 pre-filter: apply SKILL.md section 5 to the s4 candidates of a work directory."""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from finding_id import finding_id  # noqa: E402

FAILED = ("unparsed", "input-not-read")
GROUP_MAX = 5
DUP_LINES = 10
KEEP = {"id", "file", "line_start", "line_end", "vuln_class", "cwe", "title", "impact",
        "description", "exploit_scenario", "preconditions", "recommendation", "code_snippet",
        "source_ref", "sink_ref", "sink_symbol", "intended_behavior", "root_cause", "lens",
        "threat_ids", "confidence", "commit", "secret_hash8"}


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


def _dup_pass(kept, same):
    """Highest score wins (ties keep input order); losers carry a _survivor link."""
    order = sorted(range(len(kept)), key=lambda i: (-_score(kept[i]), i))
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


def drop_duplicates(kept):
    """DUPLICATE_OF: same file, vuln_class and sink_ref, line_start within 10 lines."""
    def same(a, b):
        return (a.get("file"), a.get("vuln_class"), a.get("sink_ref")) == \
            (b.get("file"), b.get("vuln_class"), b.get("sink_ref")) \
            and a.get("sink_ref") and abs(a["line_start"] - b["line_start"]) <= DUP_LINES
    return _dup_pass(kept, same)


def collapse_same_sink(kept):
    """Identical (file, sink_ref, cwe) merge even across vuln_class."""
    def key(c):
        return (c.get("file"), c.get("sink_ref"), c.get("cwe"), c.get("commit"))
    return _dup_pass(kept, lambda a, b: a.get("sink_ref") and key(a) == key(b))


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


def run(work_dir):
    cands, failed = load_candidates(work_dir)
    cands = [dict(c, seq=i) for i, c in enumerate(cands)]
    prep = _load(os.path.join(work_dir, "scan-prep.json"))
    files = {f["path"]: f for f in prep.get("files", [])}
    kept, rejected = apply_filters(cands, files)
    kept, rej = attach_secret_hash(kept, prep.get("history_leads", []))
    rejected += rej
    kept, rej = drop_duplicates(kept)
    rejected += rej
    kept, rej = collapse_same_sink(kept)
    rejected += rej
    survivors = assign_ids(kept)
    rejected = finalize_rejected(sorted(rejected, key=lambda r: r["_c"]["seq"]), survivors)
    for s in survivors:
        for k in set(s) - KEEP:
            del s[k]
    groups = group_for_s6(survivors)
    sdir = os.path.join(work_dir, "s6")
    os.makedirs(sdir, exist_ok=True)
    for old in os.listdir(sdir):
        if old.startswith("group-") and old.endswith(".json"):
            os.remove(os.path.join(sdir, old))
    for k, g in enumerate(groups, 1):
        with open(os.path.join(work_dir, "s6", "group-%d.json" % k), "w", encoding="utf-8") as fh:
            json.dump(g, fh, indent=2)
    out = {"survivors": survivors, "rejected": rejected, "restored": [],
           "groups": [[c["id"] for c in g] for g in groups], "failed_agents": failed}
    with open(os.path.join(work_dir, "s5.json"), "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=2)
    return out


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("work_dir")
    ap.add_argument("--target", required=True)
    ap.add_argument("--prior")
    ap.add_argument("--mode", choices=("additive", "fresh"))
    a = ap.parse_args(argv)
    out = run(a.work_dir)
    print("survivors %d, rejected %d, restored %d" % (
        len(out["survivors"]), len(out["rejected"]), len(out["restored"])))
    for k, g in enumerate(out["groups"], 1):
        print("group-%d: %s" % (k, " ".join(g)))
    if out["failed_agents"]:
        print("failed agents: %s" % " ".join(out["failed_agents"]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
