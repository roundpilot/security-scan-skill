#!/usr/bin/env python3
"""Test suite for assets/prefilter.py."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ASSETS = os.path.join(os.path.dirname(HERE), "skills", "security-scan", "assets")
sys.path.insert(0, ASSETS)

import assemble_findings  # noqa: E402
import file_hash  # noqa: E402
import prefilter as mod  # noqa: E402
import validate_findings  # noqa: E402
from finding_id import finding_id  # noqa: E402

CLI = os.path.join(ASSETS, "prefilter.py")
FILES = {
    "src/a.py": {"path": "src/a.py", "class": "source", "lines": 100},
    "tests/t.py": {"path": "tests/t.py", "class": "test", "lines": 50},
}
FAKE_KEY = "sk_live_" + "madeup0000test"
PRIOR_ID = finding_id("src/a.py", "CWE-89", "run")


def cand(**kw):
    c = {"file": "src/a.py", "line_start": 10, "line_end": 12, "vuln_class": "injection",
         "cwe": "CWE-89", "title": "t", "source_ref": "src/a.py:5", "sink_ref": "src/a.py:10",
         "sink_symbol": "run", "confidence": {"score": 0.8, "reason": "r"}}
    c.update(kw)
    return c


def make_target(root):
    os.makedirs(os.path.join(root, "src"), exist_ok=True)
    with open(os.path.join(root, "src", "a.py"), "w") as fh:
        fh.write("def run(q):\n    db.execute(q)\n")


def edit_target(root):
    with open(os.path.join(root, "src", "a.py"), "a") as fh:
        fh.write("# edited\n")


def record(target, **kw):
    """A prior confirmed record at cand()'s sink, hashed by file_hash."""
    r = {"id": PRIOR_ID, "title": "prior", "vuln_class": "injection", "cwe": "CWE-89",
         "file": "src/a.py", "line_start": 10, "line_end": 12, "source_ref": "src/a.py:5",
         "sink_ref": "src/a.py:10", "sink_symbol": "run", "description": "prior text",
         "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "code_snippet": "q = 1",
         "first_seen_run": 1, "status": "new",
         "verification": {"verdict": "TRUE_POSITIVE", "verified_by": ["s6", "s10"], "corrections": []},
         "cited_file_hashes": [{"path": p, "sha256": h}
                               for p, h in file_hash.hash_files(target, ["src/a.py"])]}
    r.update(kw)
    return r


def rejection(rid, **kw):
    r = {"id": rid, "title": "t", "file": "src/a.py", "line_start": 10,
         "reason_code": "FALSE_POSITIVE", "reason": "r", "rejected_at_stage": "s6",
         "duplicate_of": None, "cvss_vector": None}
    r.update(kw)
    return r


def doc(findings=(), rejected=(), mode="additive"):
    return {"schema_version": "1.2", "run": {"mode": mode}, "findings": list(findings),
            "rejected": list(rejected)}


def write_agent(work, name, status="ok", cands=()):
    os.makedirs(os.path.join(work, "agents"), exist_ok=True)
    rec = {"type": "security-scan:s4", "status": status,
           "result": {"candidates": list(cands), "positive_controls": [],
                      "files_examined": 1, "held_back": ""} if status == "ok" else None}
    with open(os.path.join(work, "agents", name + ".json"), "w") as fh:
        json.dump(rec, fh)


def write_fixcheck(work, name, checks, status="ok"):
    os.makedirs(os.path.join(work, "agents"), exist_ok=True)
    rec = {"type": "security-scan:fix-check", "status": status,
           "result": {"checks": list(checks)} if status == "ok" else None}
    with open(os.path.join(work, "agents", name + ".json"), "w") as fh:
        json.dump(rec, fh)


def check(fid, verdict, rec=None, reason="evidence at src/a.py:10"):
    return {"id": fid, "verdict": verdict, "reason": reason, "record": rec}


def fixed_ids(entries):
    return [e["id"] for e in entries]


def confirmed(sym, file="src/a.py", **kw):
    """A prior confirmed record for selection and bundles."""
    r = {"id": finding_id(file, "CWE-89", sym), "file": file, "cwe": "CWE-89", "sink_symbol": sym,
         "source_ref": file + ":5", "sink_ref": file + ":10", "also_seen_at": [],
         "verification": {"verdict": "TRUE_POSITIVE", "verified_by": ["s6"], "corrections": []}}
    r.update(kw)
    return r


class Filters(unittest.TestCase):
    def one(self, c):
        kept, rej = mod.apply_filters([c], FILES)
        return kept, rej

    def check_rej(self, rej, code):
        self.assertEqual(len(rej), 1)
        self.assertEqual(rej[0]["reason_code"], code)
        self.assertEqual(rej[0]["rejected_at_stage"], "s5")

    def test_test_path(self):
        kept, rej = self.one(cand(file="tests/t.py"))
        self.assertEqual(kept, [])
        self.check_rej(rej, "TEST_PATH")

    def test_test_path_secret_kept(self):
        kept, rej = self.one(cand(file="tests/t.py", vuln_class="hardcoded-credential"))
        self.assertEqual((len(kept), rej), (1, []))

    def test_hallucinated_file(self):
        self.check_rej(self.one(cand(file="nope.py"))[1], "HALLUCINATED_REF")

    def test_hallucinated_line(self):
        self.check_rej(self.one(cand(line_end=101))[1], "HALLUCINATED_REF")

    def test_commit_candidate_file_may_be_gone(self):
        kept, rej = self.one(cand(file="gone.py", commit="a" * 40))
        self.assertEqual((len(kept), rej), (1, []))

    def test_low_confidence(self):
        self.check_rej(self.one(cand(confidence={"score": 0.49, "reason": ""}))[1], "LOW_CONFIDENCE")

    def test_both_refs_missing(self):
        self.check_rej(self.one(cand(source_ref="", sink_ref=""))[1], "LOW_CONFIDENCE")

    def test_duplicate_of(self):
        a = cand(confidence={"score": 0.6, "reason": ""})
        b = cand(line_start=15, confidence={"score": 0.9, "reason": ""})
        kept, rej = mod.drop_duplicates([a, b])
        self.assertEqual(kept, [b])
        self.check_rej(rej, "DUPLICATE_OF")

    def test_different_sink_siblings_kept(self):
        a, b = cand(), cand(sink_ref="src/a.py:14", line_start=14)
        kept, rej = mod.drop_duplicates([a, b])
        self.assertEqual((len(kept), rej), (2, []))

    def test_same_sink_different_vuln_class_collapsed(self):
        a = cand(confidence={"score": 0.6, "reason": ""})
        b = cand(vuln_class="other", confidence={"score": 0.9, "reason": ""})
        kept, rej = mod.collapse_same_sink([a, b])
        self.assertEqual(kept, [b])
        self.check_rej(rej, "DUPLICATE_OF")

    def test_cross_cwe_not_collapsed(self):
        kept, rej = mod.collapse_same_sink([cand(), cand(cwe="CWE-78")])
        self.assertEqual((len(kept), rej), (2, []))


class Fixes(unittest.TestCase):
    def test_no_sink_ref_not_collapsed(self):
        a, b = cand(sink_ref="", title="a"), cand(sink_ref="", title="b")
        kept, rej = mod.collapse_same_sink([a, b])
        self.assertEqual((len(kept), rej), (2, []))

    def test_malformed_records_rejected(self):
        for field, val in (("file", None), ("line_start", None), ("sink_symbol", ""),
                           ("title", 3), ("line_end", True)):
            kept, rej = mod.apply_filters([cand(**{field: val})], FILES)
            self.assertEqual(kept, [])
            self.assertEqual(rej[0]["reason_code"], "HALLUCINATED_REF")
            self.assertEqual(rej[0]["reason"], "malformed record: " + field)

    def test_malformed_ref_commit_and_class_types_rejected(self):
        bad = [(f, v) for f in ("commit", "source_ref", "sink_ref", "vuln_class") for v in (["x"], {"a": 1})]
        kept, rej = mod.apply_filters([cand(**{f: v}) for f, v in bad] + [cand(vuln_class=None)], FILES)
        self.assertEqual(kept, [])
        self.assertEqual([(r["reason_code"], r["reason"]) for r in rej],
                         [("HALLUCINATED_REF", "malformed record: " + f) for f, _ in bad + [("vuln_class", None)]])
        self.assertEqual(len(mod.apply_filters([cand(commit=None, source_ref=None)], FILES)[0]), 1)

    def test_malformed_rejections_validate(self):
        with open(os.path.join(ASSETS, "findings.schema.json"), encoding="utf-8") as fh:
            item = json.load(fh)["properties"]["rejected"]["items"]
        bad = [cand(title=5), cand(title=None), cand(title="", confidence={"score": 0.1, "reason": "r"}),
               cand(file=None), cand(file=7, title=[]),
               cand(line_start=True), cand(line_start=False, line_end=True), cand(sink_symbol="")]
        _, rej = mod.apply_filters(bad, FILES)
        self.assertEqual(len(rej), len(bad))
        for r in mod.finalize_rejected(rej, []):
            errs = []
            validate_findings.walk(r, item, "", errs)
            self.assertEqual(errs, [], r)
            self.assertTrue(r["title"])
        self.assertEqual([(r["title"], r["file"], r["line_start"]) for r in rej[:7]],
                         [("(malformed record)", "src/a.py", 10)] * 3 + [("t", "(unknown)", 10),
                          ("(malformed record)", "(unknown)", 10), ("t", "src/a.py", 1), ("t", "src/a.py", 1)])

    def test_nan_score_low_confidence(self):
        kept, rej = mod.apply_filters([cand(confidence={"score": float("nan")})], FILES)
        self.assertEqual((kept, rej[0]["reason_code"]), ([], "LOW_CONFIDENCE"))

    def test_malformed_confidence_low_confidence(self):
        for conf in ("high", [0.9], 0.9, {"score": True}):
            kept, rej = mod.apply_filters([cand(confidence=conf)], FILES)
            self.assertEqual((kept, rej[0]["reason_code"]), ([], "LOW_CONFIDENCE"))
        kept, _ = mod.drop_duplicates([cand(confidence="high"), cand(line_start=12)])
        self.assertEqual(len(kept), 1)

    def test_commit_line_end_not_checked(self):
        kept, rej = mod.apply_filters([cand(commit="a" * 40, line_end=500)], FILES)
        self.assertEqual((len(kept), rej), (1, []))


class Ids(unittest.TestCase):
    def test_collision_suffix_order(self):
        late = cand(sink_ref="src/a.py:40", line_start=40)
        early = cand(sink_ref="src/a.py:20", line_start=20)
        out = mod.assign_ids([late, early])
        base = finding_id("src/a.py", "CWE-89", "run")
        self.assertEqual([c["id"] for c in out], [base + "-2", base])
        notes = []
        mod.assign_ids([cand(sink_ref="src/a.py:40"), cand(sink_ref="src/a.py:20")], notes=notes)
        self.assertEqual(notes, ["s5: collision suffix %s-2" % base])

    def test_commit_candidate_gets_hash8(self):
        c = cand(file="old.py", commit="b" * 40, line_start=3)
        lead = {"commit": "b" * 40, "path": "old.py", "line": 3, "hash8": "deadbeef"}
        kept, rej = mod.attach_secret_hash([c], [lead])
        self.assertEqual((kept[0]["secret_hash8"], rej), ("deadbeef", []))

    def test_commit_candidate_without_lead_rejected(self):
        kept, rej = mod.attach_secret_hash([cand(commit="b" * 40)], [])
        self.assertEqual(kept, [])
        self.assertEqual(rej[0]["reason_code"], "HALLUCINATED_REF")
        self.assertEqual(rej[0]["rejected_at_stage"], "s5")


class Groups(unittest.TestCase):
    def test_groups_capped_at_five(self):
        sibs = [cand(sink_ref="src/a.py:%d" % (10 + i)) for i in range(7)]
        self.assertEqual([len(g) for g in mod.group_for_s6(sibs)], [5, 2])


class Cli(unittest.TestCase):
    def test_bundles_clean_and_cleared(self):
        sibs = [cand(sink_ref="src/a.py:%d" % (20 + i * 20), line_start=20 + i * 20,
                     line_end=20 + i * 20, sink_symbol="f%d" % i) for i in range(3)]
        work, out, _ = self.run_cli([("a1", "ok", sibs), ("a2", "ok", [cand(file=None)])])
        self.assertEqual(len(out["groups"]), 3)
        sdir = os.path.join(work, "s6")
        for name in os.listdir(sdir):
            with open(os.path.join(sdir, name)) as fh:
                self.assertTrue(all("agent" not in c and "seq" not in c for c in json.load(fh)))
        self.assertTrue(all("agent" not in c for c in out["survivors"]))
        write_agent(work, "a1", "ok", sibs[:1])
        subprocess.run([sys.executable, "-I", CLI, work, "--target", work], check=True,
                       capture_output=True)
        self.assertEqual(os.listdir(sdir), ["group-1.json"])

    def run_cli(self, agents):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        for name, status, cands in agents:
            write_agent(tmp.name, name, status, cands)
        with open(os.path.join(tmp.name, "scan-prep.json"), "w") as fh:
            json.dump({"files": list(FILES.values()), "history_leads": []}, fh)
        p = subprocess.run([sys.executable, "-I", CLI, tmp.name, "--target", tmp.name],
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        with open(os.path.join(tmp.name, "s5.json")) as fh:
            return tmp.name, json.load(fh), p.stdout

    def test_list_or_dict_fields_never_crash_the_run(self):
        bad = [cand(commit=["a" * 40]), cand(commit={"a": 1}), cand(vuln_class=["injection"]),
               cand(sink_ref={"a": 1}), cand(source_ref=["src/a.py:5"])]
        _, out, _ = self.run_cli([("a1", "ok", bad)])
        self.assertEqual((out["survivors"], [r["reason_code"] for r in out["rejected"]]),
                         ([], ["HALLUCINATED_REF"] * len(bad)))

    def test_backslash_and_dot_slash_paths_normalised(self):
        _, out, _ = self.run_cli([("a1", "ok", [cand(file="src\\a.py", source_ref=".\\src\\a.py:5",
                                                     sink_ref="./src/a.py:10")])])
        self.assertEqual(out["rejected"], [])
        s = out["survivors"][0]
        self.assertEqual((s["id"], s["file"], s["source_ref"], s["sink_ref"]),
                         (PRIOR_ID, "src/a.py", "src/a.py:5", "src/a.py:10"))

    def test_failed_agent_reported(self):
        _, out, stdout = self.run_cli([("a1", "unparsed", ()), ("a2", "ok", [cand()])])
        self.assertEqual(out["failed_agents"], ["a1"])
        self.assertIn("a1", stdout)
        self.assertEqual(len(out["survivors"]), 1)

    def test_bundles_and_rejections(self):
        low = cand(sink_ref="src/a.py:60", line_start=60, line_end=60,
                   confidence={"score": 0.1, "reason": ""})
        dup = cand(line_start=12, confidence={"score": 0.7, "reason": ""})
        work, out, _ = self.run_cli([("a1", "ok", [cand(), dup, low])])
        base = finding_id("src/a.py", "CWE-89", "run")
        self.assertEqual(out["groups"], [[base]])
        self.assertEqual(out["restored"], [])
        with open(os.path.join(work, "s6", "group-1.json")) as fh:
            self.assertEqual(json.load(fh)[0]["id"], base)
        by = {r["reason_code"]: r for r in out["rejected"]}
        self.assertEqual(by["DUPLICATE_OF"]["duplicate_of"], base)
        self.assertEqual(by["DUPLICATE_OF"]["id"], base + "-2")
        self.assertEqual(set(by["LOW_CONFIDENCE"]),
                         {"id", "title", "file", "line_start", "reason_code", "reason",
                          "rejected_at_stage", "duplicate_of", "cvss_vector"})

    def history_cli(self, runs, prep=None, args=None):
        """Memory dir of run-<n> bodies; returns (work dir, s5.json, stdout)."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        target, mem, work = (os.path.join(tmp.name, n) for n in ("target", "mem", "work"))
        make_target(target)
        for n, body in runs(target):
            os.makedirs(os.path.join(mem, n))
            with open(os.path.join(mem, n, "findings.json"), "w") as fh:
                fh.write(body if isinstance(body, str) else json.dumps(body))
        write_agent(work, "a1", "ok", [cand()])
        with open(os.path.join(work, "scan-prep.json"), "w") as fh:
            json.dump(dict({"files": list(FILES.values()), "history_leads": []}, **(prep or {})), fh)
        argv = args(target, mem) if args else [work, "--target", target, "--history", mem]
        p = subprocess.run([sys.executable, "-I", CLI] + argv, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.stderr = p.stderr
        if args:
            return work, None, p.stdout
        with open(os.path.join(work, "s5.json")) as fh:
            return work, json.load(fh), p.stdout

    def test_cli_history_restores(self):
        _, out, stdout = self.history_cli(lambda t: [("run-9", "{not json"),
                                                     ("run-10", doc([record(t)]))])
        self.assertEqual([r["id"] for r in out["restored"]], [PRIOR_ID])
        self.assertEqual((out["survivors"], out["groups"]), ([], []))
        self.assertIn("run-9", stdout)
        self.assertIn("history: 1 runs", stdout)
        self.assertNotIn("check --target", stdout)

    def test_cli_s10_skip_file(self):
        clean = {"commit": "a" * 40, "dirty": False}
        for prep, eligible in ((clean, [PRIOR_ID]), (dict(clean, dirty=True), []),
                               (dict(clean, commit="b" * 40), []), (dict(clean, commit=None), [])):
            with self.subTest(prep=prep):
                def runs(t):
                    d = doc([record(t)])
                    d["run"].update(commit="a" * 40 if prep["commit"] else None, dirty=False)
                    return [("run-1", d)]
                work, out, _ = self.history_cli(runs, prep)
                self.assertEqual(len(out["restored"]), 1)
                with open(os.path.join(work, "s10-skip.json")) as fh:
                    self.assertEqual(json.load(fh), eligible)

    def test_cli_notice_when_compare_lists_everything(self):
        wrong = tempfile.TemporaryDirectory()
        self.addCleanup(wrong.cleanup)
        _, _, stdout = self.history_cli(
            lambda t: [("run-1", doc([record(t)]))],
            args=lambda t, mem: [os.path.join(os.path.dirname(t), "work"), "--target", wrong.name,
                                 "--history", mem])
        self.assertIn("check --target", stdout)

    def test_cli_incremental_unreadable_last_run_runs_additive(self):
        notice = "incremental: the last run is unreadable, running additive"
        _, out, stdout = self.history_cli(lambda t: [("run-1", doc([record(t)])), ("run-2", "{not json")],
                                          args=None)
        self.assertNotIn(notice, stdout + self.stderr)
        work, _, stdout = self.history_cli(
            lambda t: [("run-1", doc([record(t)])), ("run-2", "{not json")],
            args=lambda t, mem: [os.path.join(os.path.dirname(t), "work"), "--target", t, "--history", mem,
                                 "--mode", "incremental"])
        self.assertIn(notice, self.stderr.splitlines())
        with open(os.path.join(work, "s5.json")) as fh:
            self.assertEqual([s["id"] for s in json.load(fh)["survivors"]], [PRIOR_ID])
        _, _, stdout = self.history_cli(
            lambda t: [("run-1", doc([record(t)])), ("run-2", "{not json")],
            args=lambda t, mem: ["--contested", "--history", mem, "--target", t, "--mode", "incremental"])
        # stdout of --contested is one id per line, nothing else
        self.assertEqual(stdout, "")
        self.assertIn(notice, self.stderr.splitlines())

    def test_cli_contested_ids(self):
        _, _, stdout = self.history_cli(
            lambda t: [("run-1", doc([record(t)])), ("run-2", doc(rejected=[rejection(PRIOR_ID)]))],
            args=lambda t, mem: ["--contested", "--history", mem, "--target", t])
        self.assertEqual(stdout.splitlines(), [PRIOR_ID])


class CarryForward(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.target = tmp.name
        make_target(self.target)

    def cf(self, docs, *cands, mode="additive"):
        return mod.carry_forward(list(cands) or [cand()], docs, self.target, mode)

    def test_collision_note_only_for_a_new_suffix(self):
        prior = [record(self.target), record(self.target, id=PRIOR_ID + "-2", sink_ref="src/a.py:20", line_start=20)]
        refound = [cand(), cand(sink_ref="src/a.py:20", line_start=20)]
        notes = []
        mod.carry_forward([dict(c) for c in refound], [doc(prior)], self.target, "additive", None, notes)
        self.assertEqual(notes, [])
        notes = []
        mod.carry_forward(refound + [cand(sink_ref="src/a.py:40", line_start=40)], [doc(prior)], self.target,
                          "additive", None, notes)
        self.assertEqual(notes, ["s5: collision suffix %s-3" % PRIOR_ID])

    def test_whole_restore_unchanged_files(self):
        corr = [{"field": "code_snippet", "was": 'k = "%s"' % FAKE_KEY, "now": "k", "stage": "s10"}]
        prior = record(self.target, code_snippet='API_KEY = "%s"' % FAKE_KEY,
                       verification={"verdict": "TRUE_POSITIVE", "verified_by": ["s6", "s10"],
                                     "corrections": corr})
        to_s6, restored, rej = self.cf([doc([prior])])
        self.assertEqual((to_s6, rej, len(restored)), ([], [], 1))
        r = restored[0]
        self.assertEqual(set(r), set(prior))
        self.assertEqual((r["status"], r["description"], r["first_seen_run"]), ("carried", "prior text", 1))
        self.assertEqual(r["verification"]["verified_by"], ["s6", "s10"])
        self.assertEqual(r["cited_file_hashes"], prior["cited_file_hashes"])
        self.assertNotIn(FAKE_KEY, json.dumps(r))
        self.assertIn("[REDACTED]", r["code_snippet"])
        self.assertEqual(mod._restore({"sink_ref": "src/token.py:10"})["sink_ref"], "src/token.py:10")
        skipped = record(self.target, verification={
            "verdict": "TRUE_POSITIVE", "verified_by": ["s6", "s10-skipped-unchanged"], "corrections": []})
        self.assertEqual(len(self.cf([doc([skipped])])[1]), 1)

    def test_changed_files_get_fresh_s6(self):
        no_s10 = record(self.target, verification={
            "verdict": "TRUE_POSITIVE", "verified_by": ["s6"], "corrections": []})
        to_s6, restored, _ = self.cf([doc([no_s10])])
        self.assertEqual((restored, to_s6[0]["status"]), ([], "carried"))
        to_s6, restored, _ = self.cf([doc([record(self.target, first_seen_run=2)]), doc()])
        self.assertEqual((restored, to_s6[0]["status"], to_s6[0]["first_seen_run"]), ([], "regressed", 2))
        prior = record(self.target)
        edit_target(self.target)
        to_s6, restored, _ = self.cf([doc([prior])])
        self.assertEqual(restored, [])
        c = to_s6[0]
        self.assertEqual((c["id"], c["status"], c["first_seen_run"]), (PRIOR_ID, "carried", 1))
        self.assertNotIn("verification", c)
        self.assertNotIn("cvss_vector", c)

    def test_exit_status_check(self):
        # the extra id would make file_hash --compare exit 2, so nothing counts as unchanged
        to_s6, restored, _ = self.cf([doc([record(self.target), {"id": "not-an-id"}])])
        self.assertEqual((restored, to_s6[0]["status"]), ([], "carried"))

    def test_contested_exception(self):
        prior = record(self.target)
        to_s6, restored, _ = self.cf([doc(rejected=[rejection(PRIOR_ID)]), doc([prior])])
        self.assertEqual((restored, to_s6[0]["id"], to_s6[0]["status"]), ([], PRIOR_ID, "carried"))

    def test_cwe_pinned_to_known_confirmed(self):
        prior = record(self.target)
        lo = cand(cwe="CWE-564", line_start=12, confidence={"score": 0.6, "reason": ""})
        to_s6, restored, rej = self.cf([doc([prior])], cand(cwe="CWE-564"), lo)
        self.assertEqual(([r["id"] for r in restored], to_s6), ([PRIOR_ID], []))
        self.assertEqual(rej[0]["_c"]["cwe"], "CWE-89")
        to_s6, _, _ = self.cf([doc([prior])], cand(cwe="CWE-564", vuln_class="other"))
        self.assertEqual(to_s6[0]["cwe"], "CWE-564")

    def test_restore_only_same_sink(self):
        to_s6, restored, _ = self.cf([doc([record(self.target)])],
                                     cand(sink_ref="src/a.py:14", line_start=14))
        self.assertEqual((restored, to_s6[0]["id"], to_s6[0]["status"]), ([], PRIOR_ID, "carried"))

    def test_duplicate_swap_keeps_prior_record(self):
        other = cand(sink_symbol="handler", confidence={"score": 0.9, "reason": ""})
        to_s6, restored, rej = self.cf([doc([record(self.target)])], other, cand())
        self.assertEqual(([r["id"] for r in restored], to_s6), ([PRIOR_ID], []))
        self.assertEqual(rej[0]["_c"]["sink_symbol"], "handler")
        self.assertEqual(rej[0]["_survivor"]["id"], PRIOR_ID)

    def test_unreadable_last_run_counts_as_carried(self):
        to_s6, restored, _ = self.cf([doc([record(self.target)]), {}])
        self.assertEqual((restored, to_s6[0]["status"]), ([], "carried"))

    def test_fresh_mode_skips_history(self):
        docs = [doc([record(self.target)])]
        to_s6, restored, _ = self.cf(docs, cand(cwe="CWE-564"), mode="fresh")
        self.assertEqual((restored, to_s6[0]["cwe"]), ([], "CWE-564"))
        self.assertNotIn("status", to_s6[0])
        to_s6, restored, _ = self.cf(docs, mode="fresh")
        self.assertEqual((restored, len(to_s6)), ([], 1))


class Contested(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.target = tmp.name
        make_target(self.target)

    def history(self, *sides):
        """tp confirmed, fp s6 FALSE_POSITIVE with evidence, s5 filter rejection, rej no evidence."""
        rec = record(self.target)
        ev = {"sink_ref": rec["sink_ref"], "cited_file_hashes": rec["cited_file_hashes"]}
        kinds = {"fp": dict(ev), "s5": dict(ev, reason_code="LOW_CONFIDENCE", rejected_at_stage="s5"),
                 "rej": {}}
        return [doc([rec]) if s == "tp" else doc(rejected=[rejection(PRIOR_ID, **kinds[s])])
                for s in sides]

    def contested(self, docs):
        return mod.contested_ids(docs, self.target)

    def test_contested_settles_after_two_agreeing_runs(self):
        self.assertEqual(self.contested(self.history("tp", "rej", "tp")), {PRIOR_ID})
        self.assertEqual(self.contested(self.history("tp", "rej", "tp", "tp", "tp")), set())
        self.assertEqual(self.contested(self.history("tp", "fp", "fp")), set())
        # no evidence, or an s5 filter rejection, never settles
        self.assertEqual(self.contested(self.history("tp", "rej", "rej")), {PRIOR_ID})
        self.assertEqual(self.contested(self.history("tp", "s5", "s5")), {PRIOR_ID})

    def test_sink_ref_change_breaks_agreement(self):
        docs = self.history("tp", "rej", "tp", "tp")
        docs[3]["findings"][0] = dict(docs[3]["findings"][0], sink_ref="src/a.py:14")
        self.assertEqual(self.contested(docs), {PRIOR_ID})

    def test_contested_reopens_on_cited_change(self):
        docs = self.history("tp", "rej", "tp", "tp", "tp")
        fps = self.history("tp", "fp", "fp")
        self.assertEqual(self.contested(self.history("tp", "rej", "tp", "tp", "rej")), {PRIOR_ID})
        edit_target(self.target)
        self.assertEqual(self.contested(docs), {PRIOR_ID})
        self.assertEqual(self.contested(fps), {PRIOR_ID})

    def test_fixed_id_not_contested_until_reported_again(self):
        docs = self.history("tp", "fp")
        self.assertEqual(self.contested(docs), {PRIOR_ID})
        docs[1]["run"]["fixed"] = [{"id": PRIOR_ID, "title": "prior", "reason": "guarded"}]
        self.assertEqual(self.contested(docs), set())
        docs.append(doc())
        self.assertEqual(self.contested(docs), set())
        docs.append(doc([record(self.target)]))
        self.assertEqual(self.contested(docs), {PRIOR_ID})

    def test_contested_reopens_after_fresh_run(self):
        docs = self.history("tp", "rej", "tp", "tp")
        docs[3]["run"]["mode"] = "fresh"
        self.assertEqual(self.contested(docs), {PRIOR_ID})
        docs.append(doc([record(self.target)]))
        self.assertEqual(self.contested(docs), {PRIOR_ID})
        docs.append(doc([record(self.target)]))
        self.assertEqual(self.contested(docs), set())


class FixCheckSelect(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = tmp.name

    def test_selects_changed_renamed_deleted_or_all_on_boundary(self):
        fs = [confirmed("a"), confirmed("b", "src/b.py"),
              confirmed("c", "src/b.py", also_seen_at=["src/c.py:3"]), confirmed("d", "src/d.py"),
              confirmed("e", "src/b.py", source_ref="src/a.py:2"),
              confirmed("h", "old.py", commit="a" * 40), confirmed("i", "old.py", commit="b" * 40),
              dict(confirmed("z"), verification={"verdict": "FALSE_POSITIVE"})]
        changes = {"changed": ["src/a.py"], "added": [], "deleted": ["src/c.py"],
                   "renamed": [["src/d.py", "src/e.py"]], "boundary_changed": False}
        prep = {"history_reachable": {fs[5]["id"]: False, fs[6]["id"]: True}}
        got = mod.fixcheck_targets(doc(fs), changes, prep)
        self.assertEqual([f["sink_symbol"] for f in got], ["a", "c", "d", "e", "h"])
        got = mod.fixcheck_targets(doc(fs), dict(changes, boundary_changed=True), prep)
        self.assertEqual(len(got), 7)
        self.assertEqual(mod.fixcheck_targets({}, changes, prep), [])

    def test_bundle_carries_history_reachable(self):
        secret = confirmed("run", commit="a" * 40, secret_hash8="deadbeef",
                           code_snippet='KEY = "%s"' % FAKE_KEY)
        other, unknown = confirmed("other"), confirmed("third", commit="b" * 40, secret_hash8="cafebabe")
        lines = mod.fixcheck_bundles([secret, other, unknown], {"history_reachable": {secret["id"]: False}},
                                     self.work)
        self.assertEqual(lines, ["group-1: %s %s %s" % (secret["id"], other["id"], unknown["id"])])
        with open(os.path.join(self.work, "fixcheck", "group-1.json")) as fh:
            bundle = json.load(fh)
        self.assertEqual(bundle["survey_map"], os.path.join(os.path.abspath(self.work), "survey-map.md"))
        a, b, c = bundle["findings"]
        self.assertIs(a["history_reachable"], False)
        self.assertNotIn("history_reachable", b)
        self.assertIsNone(c["history_reachable"])  # scan-prep without --prior: never fixed
        self.assertNotIn(FAKE_KEY, json.dumps(bundle))

    def test_bundles_grouped_by_file_and_cleared(self):
        fs = [confirmed("f%d" % i) for i in range(7)] + [confirmed("g", "src/b.py")]
        lines = mod.fixcheck_bundles(fs, {}, self.work)
        self.assertEqual([len(l.split(": ")[1].split()) for l in lines], [5, 2, 1])
        mod.fixcheck_bundles(fs[:1], {}, self.work)
        self.assertEqual(os.listdir(os.path.join(self.work, "fixcheck")), ["group-1.json"])

    def test_cli_fixcheck(self):
        target, mem = os.path.join(self.work, "t"), os.path.join(self.work, "mem")
        work = os.path.join(self.work, "w")
        make_target(target)
        os.makedirs(os.path.join(mem, "run-1"))
        os.makedirs(work)
        with open(os.path.join(mem, "run-1", "findings.json"), "w") as fh:
            json.dump(doc([record(target)]), fh)
        with open(os.path.join(work, "scan-prep.json"), "w") as fh:
            json.dump({"files": list(FILES.values()), "history_leads": []}, fh)
        for changed, want in ((["src/a.py"], ["group-1: " + PRIOR_ID]), ([], [])):
            with open(os.path.join(work, "changes.json"), "w") as fh:
                json.dump({"changed": changed, "deleted": [], "renamed": [], "boundary_changed": False}, fh)
            p = subprocess.run([sys.executable, "-I", CLI, work, "--fixcheck", "--history", mem,
                                "--target", target], capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(p.stdout.splitlines(), ["history: 1 runs"] + want)


class FixCheckMerge(unittest.TestCase):
    def s4(self, **kw):
        return dict(cand(**kw), id=PRIOR_ID, agent="a1", seq=0)

    def test_still_present_drops_s4_duplicate(self):
        rec = dict(cand(line_start=14, line_end=16, sink_ref="src/a.py:14"), id=PRIOR_ID, first_seen_run=1)
        out = mod.merge_fix_checks([self.s4()], [check(PRIOR_ID, "still-present", rec)])
        self.assertEqual((out["to_s6"], out["dropped"], fixed_ids(out["fixed"]), out["overridden"]), ([], [PRIOR_ID], [], []))
        (r,) = out["to_s10"]
        self.assertEqual((r["id"], r["sink_ref"], r["status"], r["first_seen_run"]),
                         (PRIOR_ID, "src/a.py:14", "carried", 1))
        self.assertEqual(r["fix_check"], {"verdict": "still-present", "overridden": False,
                                          "reason": "evidence at src/a.py:10"})

    def test_gap_goes_to_s6_then_s10(self):
        rec = dict(cand(source_ref="src/a.py:40"), id=PRIOR_ID)
        out = mod.merge_fix_checks([self.s4()], [check(PRIOR_ID, "gap", rec)])
        self.assertEqual((out["to_s10"], out["dropped"], fixed_ids(out["fixed"])), ([], [PRIOR_ID], []))
        (r,) = out["to_s6"]
        self.assertEqual((r["id"], r["source_ref"], r["fix_check"]["verdict"]), (PRIOR_ID, "src/a.py:40", "gap"))

    def test_inconclusive_changed_goes_to_s10(self):
        rec = dict(cand(line_start=20, line_end=22, sink_ref="src/a.py:20"), id=PRIOR_ID)
        out = mod.merge_fix_checks([], [check(PRIOR_ID, "inconclusive", rec, "depends on DEBUG")])
        (r,) = out["to_s10"]
        self.assertEqual((r["id"], r["line_start"], r["fix_check"]["verdict"], r["fix_check"]["reason"]),
                         (PRIOR_ID, 20, "inconclusive", "depends on DEBUG"))
        self.assertEqual((out["to_s6"], fixed_ids(out["fixed"]), out["dropped"]), ([], [], []))

    def test_fixed_without_refind_is_fixed(self):
        out = mod.merge_fix_checks([], [dict(check(PRIOR_ID, "fixed"), prior={"title": "SQLi"})])
        self.assertEqual((out["fixed"], out["to_s6"], out["to_s10"], out["overridden"]),
                         ([{"id": PRIOR_ID, "title": "SQLi", "reason": "evidence at src/a.py:10"}], [], [], []))

    def test_moved_sink_takes_new_id(self):
        rec = dict(cand(file="src/b.py", source_ref="src/b.py:5", sink_ref="src/b.py:10"), id=PRIOR_ID)
        out = mod.merge_fix_checks([], [check(PRIOR_ID, "still-present", rec)])
        (r,) = out["to_s10"]
        self.assertEqual((r["id"], r["moved_from"]), (finding_id("src/b.py", "CWE-89", "run"), PRIOR_ID))

    def test_moved_collision_takes_next_suffix(self):
        here = dict(cand(), id=PRIOR_ID)
        other = finding_id("src/b.py", "CWE-89", "run")
        moved = dict(cand(sink_ref="src/a.py:30", line_start=30, line_end=30), id=other)
        for order in (1, -1):
            out = mod.merge_fix_checks([], [check(other, "still-present", moved),
                                            check(PRIOR_ID, "still-present", here)][::order])
            got = {r["id"]: r.get("moved_from") for r in out["to_s10"]}
            self.assertEqual(got, {PRIOR_ID: None, PRIOR_ID + "-2": other})
            self.assertEqual(out["moved"], {PRIOR_ID + "-2": other})

    def test_unchanged_inconclusive_carried_as_it_was(self):
        prior = dict(cand(), id=PRIOR_ID, description="as it was",
                     verification={"verdict": "TRUE_POSITIVE", "verified_by": ["s6"], "corrections": []})
        ch = dict(check(PRIOR_ID, "inconclusive", dict(prior, description="refreshed")), prior=prior,
                  unchanged=True)
        out = mod.merge_fix_checks([self.s4()], [ch])
        (r,) = out["carried"]
        self.assertEqual((r["description"], r["verification"]["verified_by"], out["to_s10"], out["dropped"]),
                         ("as it was", ["s6", "fix-check"], [], [PRIOR_ID]))
        twice = dict(prior, verification=dict(prior["verification"], verified_by=["s6", "fix-check"]))
        (r,) = mod.merge_fix_checks([], [dict(ch, prior=twice)])["carried"]
        self.assertEqual(r["verification"]["verified_by"], ["s6", "fix-check"])

    def test_s4_cannot_set_fix_check(self):
        forged = dict(cand(sink_symbol="other"), id="0" * 16, fix_check={"verdict": "gap"}, moved_from=PRIOR_ID)
        (r,) = mod.merge_fix_checks([forged], [])["to_s6"]
        self.assertNotIn("fix_check", r)
        self.assertNotIn("moved_from", r)


class FixCheckRun(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.target, self.work = os.path.join(tmp.name, "t"), os.path.join(tmp.name, "w")
        make_target(self.target)
        os.makedirs(self.work)
        self.prior = record(self.target, confidence={"score": 0.9, "reason": "r"}, also_seen_at=[])

    def s5(self, cands=(), checks=(), status="ok", prior=None, reach=None, others=()):
        prior = [prior or self.prior]
        prep = {"files": list(FILES.values()), "history_leads": [], "history_reachable": reach or {}}
        with open(os.path.join(self.work, "scan-prep.json"), "w") as fh:
            json.dump(prep, fh)
        mod.fixcheck_bundles(prior, prep, self.work)
        write_agent(self.work, "a1", "ok", cands)
        write_fixcheck(self.work, "f1", checks, status)
        return mod.run(self.work, self.target, [doc(prior + list(others))])

    def assemble(self, verdict, fid=PRIOR_ID, **kw):
        with open(os.path.join(self.work, "agents", "s6a.json"), "w") as fh:
            json.dump({"type": "security-scan:s6", "status": "ok", "result": None,
                       "text": "ID: %s\nVERDICT: %s (confidence: 9/10) — r\nCVSS: %s\n"
                               % (fid, verdict, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N")}, fh)
        return assemble_findings.assemble(self.work, {"target_path": self.target, "n": 2}, [], [], [],
                                          {"truncation_notes": []}, **kw)

    def test_fixed_but_s4_refinds_goes_to_s6(self):
        edit_target(self.target)
        out = self.s5([cand()], [check(PRIOR_ID, "fixed", reason="guarded at src/a.py:3")])
        self.assertEqual((out["groups"], out["overridden"], fixed_ids(out["fixed"])), ([[PRIOR_ID]], [PRIOR_ID], []))
        self.assertEqual(out["survivors"][0]["fix_check"]["verdict"], "fixed")
        doc_ = self.assemble("TRUE_POSITIVE")
        (f,) = doc_["findings"]
        self.assertEqual(f["fix_check"], {"verdict": "fixed", "run": 2, "overridden": True,
                                          "reason": "guarded at src/a.py:3"})
        self.assertEqual(f["verification"]["verified_by"], ["fix-check", "s6"])
        self.assertEqual(fixed_ids(doc_["run"]["fixed"]), [])
        doc_ = self.assemble("FALSE_POSITIVE")
        self.assertEqual((doc_["findings"], fixed_ids(doc_["run"]["fixed"])), ([], [PRIOR_ID]))

    def test_fixed_refind_after_a_line_shift_is_overridden(self):
        edit_target(self.target)
        shifted = cand(line_start=12, line_end=14, sink_ref="src/a.py:12", source_ref="src/a.py:7")
        out = self.s5([shifted], [check(PRIOR_ID, "fixed")])
        self.assertEqual((out["groups"], out["overridden"], fixed_ids(out["fixed"])), ([[PRIOR_ID]], [PRIOR_ID], []))
        (s,) = out["survivors"]
        self.assertEqual((s["sink_ref"], s["fix_check"]["verdict"]), ("src/a.py:12", "fixed"))
        sibling = dict(self.prior, id=PRIOR_ID + "-2", sink_ref="src/a.py:30", line_start=30, line_end=30)
        out = self.s5([shifted], [check(PRIOR_ID, "fixed")], others=[sibling])
        self.assertEqual((out["overridden"], fixed_ids(out["fixed"])), ([], [PRIOR_ID]))
        self.assertNotIn(PRIOR_ID, [s["id"] for s in out["survivors"]])

    def test_restored_refind_still_goes_to_s6(self):
        out = self.s5([cand()], [check(PRIOR_ID, "fixed")])  # unchanged tree: s4's re-find was a restore
        self.assertEqual((out["restored"], out["groups"], out["overridden"]), ([], [[PRIOR_ID]], [PRIOR_ID]))

    def test_moved_gap_keeps_link_and_waits_for_s6(self):
        moved = dict(self.prior, sink_symbol="helper", sink_ref="src/a.py:30", line_start=30, line_end=31)
        new = finding_id("src/a.py", "CWE-89", "helper")
        out = self.s5([cand(sink_symbol="helper", sink_ref="src/a.py:30", line_start=30, line_end=31)],
                      [check(PRIOR_ID, "gap", moved)])
        self.assertEqual((out["fixed"], out["groups"], out["fixchecked"]), ([], [[new]], []))
        self.assertEqual((out["moved"], out["dropped"], out["overridden"]), ({new: PRIOR_ID}, [new], []))
        (s,) = out["survivors"]
        self.assertEqual((s["sink_ref"], s["moved_from"], s["fix_check"]["verdict"]), ("src/a.py:30", PRIOR_ID, "gap"))
        with self.assertRaises(assemble_findings.Pending):  # s6 pending: nothing is fixed yet
            self.assemble("TRUE_POSITIVE", "0" * 16)
        self.assertEqual(fixed_ids(self.assemble("TRUE_POSITIVE", "0" * 16, s6_failed=[new])["run"]["fixed"]), [])
        os.remove(os.path.join(self.work, "s6-superseded.json"))
        doc_ = self.assemble("TRUE_POSITIVE", new)
        (f,) = doc_["findings"]
        self.assertEqual((f["id"], f["moved_from"], fixed_ids(doc_["run"]["fixed"])), (new, PRIOR_ID, []))
        self.assertEqual(fixed_ids(self.assemble("FALSE_POSITIVE", new)["run"]["fixed"]), [PRIOR_ID])

    def test_s4_pairs_by_base_and_sink_ref(self):
        edit_target(self.target)
        held = dict(self.prior, line_start=14, line_end=15, sink_ref="src/a.py:14")
        fresh = cand(line_start=5, line_end=5, sink_ref="src/a.py:5", source_ref="src/a.py:2")
        out = self.s5([fresh, cand(line_start=14, line_end=15, sink_ref="src/a.py:14")],
                      [check(PRIOR_ID, "still-present", held)])
        (s,) = out["survivors"]
        self.assertEqual((s["id"], s["sink_ref"]), (PRIOR_ID + "-2", "src/a.py:5"))
        self.assertEqual([(r["id"], r["sink_ref"]) for r in out["fixchecked"]], [(PRIOR_ID, "src/a.py:14")])
        self.assertEqual((out["dropped"], out["rejected"]), ([PRIOR_ID], []))

    def test_inconclusive_unchanged_carries_as_is(self):
        out = self.s5([cand()], [check(PRIOR_ID, "inconclusive", dict(self.prior, description="new"),
                                       "depends on TLS_MODE")])
        (r,) = out["restored"]
        self.assertEqual((r["id"], r["description"], r["status"]), (PRIOR_ID, "prior text", "carried"))
        self.assertEqual(r["fix_check"], {"verdict": "inconclusive", "overridden": False,
                                          "reason": "depends on TLS_MODE"})
        self.assertEqual(r["verification"]["verified_by"], ["s6", "s10", "fix-check"])
        self.assertEqual((out["fixchecked"], out["survivors"], out["dropped"]), ([], [], [PRIOR_ID]))
        (f,) = self.assemble("TRUE_POSITIVE")["findings"]
        self.assertEqual(f["fix_check"]["run"], 2)
        edit_target(self.target)
        out = self.s5([], [check(PRIOR_ID, "inconclusive", dict(self.prior, description="new"))])
        self.assertEqual(([r["description"] for r in out["fixchecked"]], out["restored"]), (["new"], []))

    def test_commit_citation_frozen(self):
        secret = dict(self.prior, commit="a" * 40, secret_hash8="deadbeef")
        moved = {"file": "src/a.py", "line_start": 40, "line_end": 40, "code_snippet": "other",
                 "commit": "b" * 40, "secret_hash8": "00000000", "description": "rotated?",
                 "source_ref": "src/a.py:1", "sink_ref": "src/a.py:2", "sink_symbol": "other", "also_seen_at": ["x.py:1"]}
        out = self.s5([], [check(PRIOR_ID, "inconclusive", moved)], prior=secret, reach={PRIOR_ID: True})
        (r,) = out["fixchecked"]  # not a git repo: the commit copy cannot be shown unchanged
        self.assertEqual({k: r[k] for k in ("file", "line_start", "line_end", "code_snippet", "commit",
                                             "secret_hash8", "description", "source_ref", "sink_ref",
                                             "sink_symbol", "also_seen_at")},
                         {"file": "src/a.py", "line_start": 10, "line_end": 12, "code_snippet": "q = 1",
                          "commit": "a" * 40, "secret_hash8": "deadbeef", "description": "rotated?",
                          "source_ref": "src/a.py:5", "sink_ref": "src/a.py:10", "sink_symbol": "run",
                          "also_seen_at": []})

    def test_refreshed_confidence_ignored_prior_floor_kept(self):
        edit_target(self.target)
        for conf in ("high", [0.9], {"score": "0.9"}, {"score": 0.2, "reason": "r"}):
            with self.subTest(conf=conf):
                out = self.s5([], [check(PRIOR_ID, "still-present", dict(self.prior, confidence=conf))])
                (r,) = out["fixchecked"]
                self.assertEqual((r["id"], r["confidence"], out["rejected"]), (PRIOR_ID, self.prior["confidence"], []))
        low = dict(self.prior, confidence={"score": 0.2, "reason": "r"})
        out = self.s5([], [check(PRIOR_ID, "still-present", low)], prior=low)
        (r,) = out["rejected"]
        self.assertEqual((r["id"], r["reason_code"], r["rejected_at_stage"], out["fixchecked"]),
                         (PRIOR_ID, "LOW_CONFIDENCE", "s5", []))

    def test_gap_same_sink_rejected_by_s6_is_fixed(self):
        edit_target(self.target)
        out = self.s5([cand()], [check(PRIOR_ID, "gap", dict(self.prior, source_ref="src/a.py:40"))])
        self.assertEqual((out["groups"], out["dropped"], fixed_ids(out["fixed"])), ([[PRIOR_ID]], [PRIOR_ID], []))
        self.assertEqual(out["overridden"], [])  # the agent said gap: never recorded as fixed
        self.assertEqual(out["survivors"][0]["source_ref"], "src/a.py:40")
        self.assertEqual(out["survivors"][0]["fix_check"]["verdict"], "gap")
        self.assertEqual(fixed_ids(self.assemble("FALSE_POSITIVE")["run"]["fixed"]), [PRIOR_ID])
        (f,) = self.assemble("TRUE_POSITIVE")["findings"]
        self.assertEqual((f["fix_check"]["verdict"], f["fix_check"]["overridden"]), ("gap", False))

    def test_same_id_never_suffixed(self):
        for edited in (False, True):
            for verdict in ("still-present", "gap", "inconclusive"):
                with self.subTest(edited=edited, verdict=verdict):
                    if edited:
                        edit_target(self.target)
                    out = self.s5([cand()], [check(PRIOR_ID, verdict, dict(self.prior, line_start=11))])
                    held = out["survivors"] + out["fixchecked"] + out["restored"]
                    self.assertEqual([r["id"] for r in held], [PRIOR_ID])
                    self.assertEqual((out["dropped"], out["rejected"]), ([PRIOR_ID], []))
                    self.assertNotIn(PRIOR_ID + "-", json.dumps(out))

    def test_still_present_record_completed_from_bundle(self):
        refreshed = {"line_start": 14, "line_end": 15, "sink_ref": "src/a.py:14", "id": "f" * 16,
                     "cwe": "CWE-1", "status": "new", "code_snippet": 'k = "%s"' % FAKE_KEY}
        out = self.s5([], [check(PRIOR_ID, "still-present", refreshed)])
        (r,) = out["fixchecked"]
        self.assertEqual((r["id"], r["cwe"], r["status"], r["sink_ref"], r["description"]),
                         (PRIOR_ID, "CWE-89", "carried", "src/a.py:14", "prior text"))
        self.assertNotIn("history_reachable", r)
        self.assertNotIn(FAKE_KEY, json.dumps(out))  # the hook masks captures; bundles are masked too

    def test_fix_check_record_paths_read_as_repo_paths(self):
        refreshed = {"file": "src\\a.py", "source_ref": ".\\src\\a.py:5", "sink_ref": "./src/a.py:14",
                     "also_seen_at": ["src\\a.py:20"], "line_start": 14, "line_end": 15}
        out = self.s5([], [check(PRIOR_ID, "still-present", refreshed)])
        self.assertEqual(out["failed_fixcheck"], [])
        (r,) = out["fixchecked"]
        self.assertEqual((r["file"], r["source_ref"], r["sink_ref"], r["also_seen_at"]),
                         ("src/a.py", "src/a.py:5", "src/a.py:14", ["src/a.py:20"]))

    def test_bad_reply_fails_the_agent_and_fixes_nothing(self):
        secret = dict(self.prior, commit="a" * 40, secret_hash8="deadbeef")
        cases = [("unparsed", [], None, None),
                 ("ok", [], None, None),
                 ("ok", [check("0" * 16, "fixed")], None, None),
                 ("ok", [check(PRIOR_ID, "fixed"), check(PRIOR_ID, "fixed")], None, None),
                 ("ok", [check(PRIOR_ID, "gone")], None, None),
                 ("ok", [check(PRIOR_ID, "still-present")], None, None),
                 ("ok", [check(PRIOR_ID, "still-present", dict(self.prior, file="nope.py"))], None, None),
                 ("ok", [check(PRIOR_ID, "still-present", dict(self.prior, line_end=101))], None, None),
                 ("ok", [check(PRIOR_ID, "inconclusive", dict(self.prior, also_seen_at=["gone.py:1"]))],
                  None, None),
                 ("ok", [check(PRIOR_ID, "fixed")], secret, {PRIOR_ID: True}),
                 ("ok", [check(PRIOR_ID, "fixed")], secret, None),
                 ("ok", [check(PRIOR_ID, "still-present", secret)], secret, {PRIOR_ID: True})]
        for status, checks, prior, reach in cases:
            with self.subTest(status=status, checks=checks, reach=reach):
                out = self.s5([], checks, status, prior, reach)
                self.assertEqual((out["failed_fixcheck"], fixed_ids(out["fixed"]), out["fixchecked"]), (["f1"], [], []))
        out = self.s5([], [check(PRIOR_ID, "fixed")], prior=secret, reach={PRIOR_ID: False})
        self.assertEqual((out["failed_fixcheck"], fixed_ids(out["fixed"])), ([], [PRIOR_ID]))
        out = self.s5([], [check(PRIOR_ID, "inconclusive", {})], prior=secret, reach={PRIOR_ID: True})
        self.assertEqual(([r["id"] for r in out["fixchecked"]], out["failed_fixcheck"]), ([PRIOR_ID], []))


B_ID = finding_id("src/b.py", "CWE-89", "load")


class Incremental(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.target, self.work = os.path.join(tmp.name, "t"), os.path.join(tmp.name, "w")
        make_target(self.target)
        os.makedirs(self.work)
        with open(os.path.join(self.target, "src", "b.py"), "w") as fh:
            fh.write("def load(p):\n    db.execute(p)\n")
        self.a = record(self.target, confidence={"score": 0.9, "reason": "r"})
        self.b = record(self.target, id=B_ID, file="src/b.py", source_ref="src/b.py:1", sink_ref="src/b.py:2",
                        sink_symbol="load", line_start=2, line_end=2, confidence={"score": 0.9, "reason": "r"},
                        cited_file_hashes=[{"path": p, "sha256": h}
                                           for p, h in file_hash.hash_files(self.target, ["src/b.py"])])

    def s5(self, docs, changes=None, cands=(), checks=None, bundle=(), failed=(), prep=None):
        """mode incremental over a dirty non-git tree; returns (s5.json, s10-skip.json)."""
        prep = dict({"files": list(FILES.values()) + [{"path": "src/b.py", "class": "source", "lines": 2}],
                     "history_leads": [], "commit": None, "dirty": True}, **(prep or {}))
        with open(os.path.join(self.work, "scan-prep.json"), "w") as fh:
            json.dump(prep, fh)
        with open(os.path.join(self.work, "changes.json"), "w") as fh:
            json.dump(dict({"changed": [], "added": [], "deleted": [], "renamed": [], "boundary_changed": False},
                           **(changes or {})), fh)
        if bundle:
            mod.fixcheck_bundles(list(bundle), prep, self.work)
        write_agent(self.work, "a1", "ok", cands)
        if checks is not None:
            write_fixcheck(self.work, "f1", checks)
        out = mod.run(self.work, self.target, docs, "incremental", failed)
        with open(os.path.join(self.work, "s10-skip.json")) as fh:
            return out, json.load(fh)

    def test_contested_sibling_keeps_a_fixed_id_on_its_sink(self):
        edit_target(self.target)
        sibling = dict(self.a, id=PRIOR_ID + "-2", sink_ref="src/a.py:30", line_start=30, line_end=30)
        shifted = cand(line_start=12, line_end=14, sink_ref="src/a.py:12", source_ref="src/a.py:7")
        docs = [doc([self.a, sibling]), doc([self.a], rejected=[rejection(PRIOR_ID + "-2")])]
        out, _ = self.s5(docs, {"changed": ["src/a.py"]}, cands=[shifted], checks=[check(PRIOR_ID, "fixed")],
                         bundle=[self.a])
        self.assertEqual((out["overridden"], fixed_ids(out["fixed"])), ([], [PRIOR_ID]))
        self.assertIn(PRIOR_ID + "-2", [s["id"] for s in out["survivors"]])  # the contested re-check

    def test_nothing_changed_carries_every_open_finding(self):
        out, skip = self.s5([doc([self.a, self.b])])
        self.assertEqual(sorted(r["id"] for r in out["restored"]), sorted([PRIOR_ID, B_ID]))
        self.assertEqual({(r["status"], r["description"]) for r in out["restored"]}, {("carried", "prior text")})
        self.assertEqual((out["survivors"], out["groups"], out["rejected"]), ([], [], []))
        self.assertEqual(sorted(skip), sorted([PRIOR_ID, B_ID]))  # dirty, no commit: skipped all the same
        unchecked = dict(self.b, verification={"verdict": "TRUE_POSITIVE", "verified_by": ["s6"], "corrections": []})
        out, skip = self.s5([doc([self.a, unchecked])])
        self.assertEqual((len(out["restored"]), skip), (2, [PRIOR_ID]))

    def test_changed_file_goes_to_its_fix_check(self):
        edit_target(self.target)
        out, skip = self.s5([doc([self.a, self.b])], {"changed": ["src/a.py"]}, bundle=[self.a],
                            checks=[check(PRIOR_ID, "fixed")])
        self.assertEqual(([r["id"] for r in out["restored"]], skip, fixed_ids(out["fixed"])), ([B_ID], [B_ID], [PRIOR_ID]))

    def test_stale_changes_still_carry_and_s10_checks(self):
        edit_target(self.target)  # --compare lists PRIOR_ID, but changes.json says nothing changed
        out, skip = self.s5([doc([self.a, self.b])])
        self.assertEqual((sorted(r["id"] for r in out["restored"]), skip), (sorted([PRIOR_ID, B_ID]), [B_ID]))
        broken = doc([self.a, self.b, {"id": "not-an-id"}])  # --compare fails: nothing is provably unchanged
        out, skip = self.s5([broken])
        self.assertEqual((sorted(r["id"] for r in out["restored"]), skip), (sorted([PRIOR_ID, B_ID]), []))

    def test_contested_with_a_cited_file_gone_not_rechecked(self):
        gone = dict(self.a, source_ref="src/gone.py:1")
        out, skip = self.s5([doc(rejected=[rejection(PRIOR_ID)]), doc([gone, self.b])])
        self.assertEqual((out["survivors"], sorted(r["id"] for r in out["restored"]), skip),
                         ([], sorted([PRIOR_ID, B_ID]), [B_ID]))
        out, _ = self.s5([doc([gone]), doc([self.b], rejected=[rejection(PRIOR_ID)])])
        self.assertEqual((out["survivors"], [r["id"] for r in out["restored"]]), ([], [B_ID]))
        secret = dict(gone, commit="a" * 40, secret_hash8="deadbeef")  # its file may be gone at HEAD
        out, _ = self.s5([doc([secret]), doc([self.b], rejected=[rejection(PRIOR_ID)])])
        self.assertEqual([s["id"] for s in out["survivors"]], [PRIOR_ID])

    def test_unreachable_history_secret_repinned(self):
        secret = dict(self.a, commit="a" * 40, secret_hash8="deadbeef")
        repin = {"history_repin": {PRIOR_ID: "b" * 40}}
        out, _ = self.s5([doc([secret, self.b])], prep=repin)
        by = {r["id"]: r for r in out["restored"]}
        self.assertEqual((by[PRIOR_ID]["commit"], "commit" in by[B_ID]), ("b" * 40, False))
        out, _ = self.s5([doc([secret]), doc([self.b], rejected=[rejection(PRIOR_ID)])], prep=repin)
        self.assertEqual([(s["id"], s["commit"]) for s in out["survivors"]], [(PRIOR_ID, "b" * 40)])

    def test_moved_fix_check_never_takes_a_carried_id(self):
        into_a = dict(self.b, file="src/a.py", sink_symbol="run", source_ref="src/a.py:1", sink_ref="src/a.py:2",
                      line_start=2, line_end=2)
        out, _ = self.s5([doc([self.a, self.b])], {"changed": ["src/b.py"]}, bundle=[self.b],
                         checks=[check(B_ID, "still-present", into_a)])
        self.assertEqual([r["id"] for r in out["restored"]], [PRIOR_ID])
        self.assertEqual([(r["id"], r["moved_from"]) for r in out["fixchecked"]], [(PRIOR_ID + "-2", B_ID)])
        self.assertEqual(out["notes"], ["s5: collision suffix %s-2" % PRIOR_ID])

    def test_positive_controls_kept_where_unchanged(self):
        ctl = [{"title": t, "description": "d", "file_refs": refs} for t, refs in
               (("a", ["src/a.py"]), ("b", ["src/b.py:2"]), ("gone", ["src/c.py"]), ("moved", ["src/d.py:4"]),
                ("none", []))]
        prior = dict(doc([self.a, self.b]), positive_controls=ctl)
        out, _ = self.s5([prior], {"changed": ["src/a.py"], "deleted": ["src/c.py"],
                                   "renamed": [["src/d.py", "src/e.py"]]}, bundle=[self.a])
        self.assertEqual([c["title"] for c in out["positive_controls"]], ["b", "none"])

    def test_boundary_change_skips_nothing(self):
        out, skip = self.s5([doc([self.a, self.b])], {"boundary_changed": True})
        self.assertEqual((len(out["restored"]), skip), (2, []))  # not bundled: carried, and s10 checks them
        out, skip = self.s5([doc([self.a, self.b])], {"boundary_changed": True}, bundle=[self.a, self.b],
                            checks=[check(PRIOR_ID, "still-present", self.a)])
        self.assertEqual(([r["id"] for r in out["fixchecked"]], out["restored"], skip), ([PRIOR_ID], [], []))
        self.assertEqual((out["fixcheck_unanswered"], out["fixcheck_failed"]), ([B_ID], []))

    def test_fix_check_failed_twice_carried_as_is(self):
        out, skip = self.s5([doc([self.a, self.b])], {"boundary_changed": True}, bundle=[self.a, self.b],
                            checks=[check(PRIOR_ID, "still-present", self.a)], failed=[B_ID])
        (r,) = out["restored"]
        self.assertEqual((r["id"], r["description"], r["status"]), (B_ID, "prior text", "carried"))
        self.assertEqual((skip, fixed_ids(out["fixed"]), out["fixcheck_failed"], out["fixcheck_unanswered"]), ([], [], [B_ID], []))
        with self.assertRaisesRegex(ValueError, "0{16}"):
            self.s5([doc([self.a, self.b])], {"boundary_changed": True}, bundle=[self.a, self.b], failed=["0" * 16])

    def test_s4_refind_of_carried_is_dropped(self):
        moved = cand(sink_ref="src/a.py:14", line_start=14, line_end=14)
        out, skip = self.s5([doc([self.a, self.b])], cands=[cand(), moved])
        self.assertEqual(sorted(r["id"] for r in out["restored"]), sorted([PRIOR_ID, B_ID]))
        self.assertEqual((out["refound"], out["dropped"]), ([PRIOR_ID], []))
        self.assertEqual([(s["id"], s["sink_ref"]) for s in out["survivors"]], [(PRIOR_ID + "-2", "src/a.py:14")])
        self.assertEqual(sorted(skip), sorted([PRIOR_ID, B_ID]))
        unchecked = dict(self.a, verification={"verdict": "TRUE_POSITIVE", "verified_by": ["s6"], "corrections": []})
        out, _ = self.s5([doc([unchecked])], cands=[cand()])  # carry_forward would send this re-find to s6
        self.assertEqual(([r["id"] for r in out["restored"]], out["survivors"], out["refound"]),
                         ([PRIOR_ID], [], [PRIOR_ID]))

    def test_contested_gets_one_s6(self):
        old = dict(self.a, fix_check={"verdict": "gap", "run": 1, "overridden": False, "reason": "r"})
        for docs, status in (([doc(rejected=[rejection(PRIOR_ID)]), doc([old, self.b])], "carried"),
                             ([doc([old]), doc([self.b], rejected=[rejection(PRIOR_ID)])], "regressed")):
            with self.subTest(status=status):
                out, skip = self.s5(docs)
                (s,) = out["survivors"]
                self.assertEqual((s["id"], s["status"], s["first_seen_run"], out["groups"]),
                                 (PRIOR_ID, status, 1, [[PRIOR_ID]]))
                self.assertEqual(set(s) & {"verification", "cvss_vector", "fix_check"}, set())
                self.assertEqual(([r["id"] for r in out["restored"]], skip), ([B_ID], [B_ID]))
                out, _ = self.s5(docs, cands=[cand()])  # an s4 re-find is the one s6 candidate
                self.assertEqual(([s["id"] for s in out["survivors"]], out["groups"]), ([PRIOR_ID], [[PRIOR_ID]]))
                with open(os.path.join(self.work, "agents", "s6a.json"), "w") as fh:
                    json.dump({"type": "security-scan:s6", "status": "ok", "result": None,
                               "text": "ID: %s\nVERDICT: FALSE_POSITIVE (confidence: 9/10) — r\nCVSS: %s\n"
                                       % (PRIOR_ID, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N")}, fh)
                d = assemble_findings.assemble(self.work, {"target_path": self.target, "n": 3}, [], [], [],
                                               {"truncation_notes": []})
                self.assertEqual(([f["id"] for f in d["findings"]], fixed_ids(d["run"]["fixed"])), ([B_ID], []))
                os.remove(os.path.join(self.work, "agents", "s6a.json"))

    def test_cli_incremental(self):
        mem = os.path.join(os.path.dirname(self.work), "mem")
        os.makedirs(os.path.join(mem, "run-1"))
        with open(os.path.join(mem, "run-1", "findings.json"), "w") as fh:
            json.dump(doc([self.a, self.b]), fh)

        def cli(*extra):
            return subprocess.run([sys.executable, "-I", CLI, "--target", self.target, "--history", mem,
                                   "--mode", "incremental"] + list(extra), capture_output=True, text=True)
        p = cli("--contested")
        self.assertEqual((p.returncode, p.stdout), (0, ""), p.stderr)
        p = cli(self.work)
        self.assertEqual(p.returncode, 2)
        self.assertIn("changes.json", p.stderr)
        self.s5([doc([self.a, self.b])], cands=[cand()])  # a carried re-find, no fix-check run
        p = cli(self.work)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertNotIn("fix-checks:", p.stdout)
        self.s5([doc([self.a, self.b])], {"boundary_changed": True}, bundle=[self.a, self.b])
        p = cli(self.work)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("fix-check unanswered: %s" % " ".join(sorted([PRIOR_ID, B_ID])), p.stdout)
        p = cli(self.work, "--fixcheck-failed", ",".join([PRIOR_ID, B_ID]))
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("restored 2", p.stdout)
        p = cli(self.work, "--fixcheck-failed", "0" * 16)
        self.assertEqual(p.returncode, 2)
        self.assertNotIn("Traceback", p.stderr)


if __name__ == "__main__":
    unittest.main()
