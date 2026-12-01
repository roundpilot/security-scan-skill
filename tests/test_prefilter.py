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

import prefilter as mod  # noqa: E402
from finding_id import finding_id  # noqa: E402

CLI = os.path.join(ASSETS, "prefilter.py")
FILES = {
    "src/a.py": {"path": "src/a.py", "class": "source", "lines": 100},
    "tests/t.py": {"path": "tests/t.py", "class": "test", "lines": 50},
}


def cand(**kw):
    c = {"file": "src/a.py", "line_start": 10, "line_end": 12, "vuln_class": "injection",
         "cwe": "CWE-89", "title": "t", "source_ref": "src/a.py:5", "sink_ref": "src/a.py:10",
         "sink_symbol": "run", "confidence": {"score": 0.8, "reason": "r"}}
    c.update(kw)
    return c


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


if __name__ == "__main__":
    unittest.main()
