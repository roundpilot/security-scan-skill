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

import file_hash  # noqa: E402
import prefilter as mod  # noqa: E402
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

    def test_nan_score_low_confidence(self):
        kept, rej = mod.apply_filters([cand(confidence={"score": float("nan")})], FILES)
        self.assertEqual((kept, rej[0]["reason_code"]), ([], "LOW_CONFIDENCE"))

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

    def test_contested_reopens_after_fresh_run(self):
        docs = self.history("tp", "rej", "tp", "tp")
        docs[3]["run"]["mode"] = "fresh"
        self.assertEqual(self.contested(docs), {PRIOR_ID})
        docs.append(doc([record(self.target)]))
        self.assertEqual(self.contested(docs), {PRIOR_ID})
        docs.append(doc([record(self.target)]))
        self.assertEqual(self.contested(docs), set())


if __name__ == "__main__":
    unittest.main()
