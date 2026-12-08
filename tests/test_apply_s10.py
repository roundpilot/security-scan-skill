#!/usr/bin/env python3
"""Test suite for assets/apply_s10.py."""
import contextlib
import copy
import io
import json
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ASSETS = os.path.join(os.path.dirname(HERE), "skills", "security-scan", "assets")
sys.path.insert(0, ASSETS)
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "hooks"))

import apply_s10 as mod  # noqa: E402
import capture  # noqa: E402
import file_hash  # noqa: E402
from finding_id import chain_id, finding_id  # noqa: E402

FIXTURE = os.path.join(HERE, "fixtures", "valid-1.2.json")
SRC = b"def run(q):\n    db.execute(q)\n\n\ndef other(x):\n    os.system(x)\n"
CVSS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
A_ID = finding_id("app.py", "CWE-89", "run")
B_ID = finding_id("app.py", "CWE-78", "other")


def finding(target, cwe, sym, line, snippet, **kw):
    f = {"id": finding_id("app.py", cwe, sym), "title": "t", "vuln_class": "injection", "cwe": cwe,
         "severity": {"likelihood": "high", "impact": "high", "overall": "high"}, "cvss_vector": CVSS,
         "confidence": {"score": 0.9, "reason": "r"}, "file": "app.py",
         "cited_file_hashes": [{"path": p, "sha256": h} for p, h in file_hash.hash_files(target, ["app.py"])],
         "line_start": line, "line_end": line, "source_ref": "app.py:%d" % line, "sink_ref": "app.py:%d" % line,
         "sink_symbol": sym, "intended_behavior": "i", "root_cause": "r", "description": "d", "impact": "i",
         "exploit_scenario": "e", "preconditions": [], "recommendation": "r", "code_snippet": snippet,
         "also_seen_at": [], "lens": "l", "threat_ids": [],
         "verification": {"verdict": "TRUE_POSITIVE", "verified_by": ["s6"], "corrections": []},
         "first_seen_run": 2, "status": "new"}
    f.update(kw)
    return f


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = self.tmp.name
        self.target = os.path.join(d, "repo")
        os.mkdir(self.target)
        with open(os.path.join(self.target, "app.py"), "wb") as fh:
            fh.write(SRC)
        self.work = os.path.join(d, "work")
        os.makedirs(os.path.join(self.work, "agents"))
        self.path = os.path.join(d, "findings.json")
        self.a = finding(self.target, "CWE-89", "run", 2, "db.execute(q)")
        self.b = finding(self.target, "CWE-78", "other", 6, "os.system(x)")
        self.write_doc([self.a, self.b])

    def tearDown(self):
        self.tmp.cleanup()

    def write_doc(self, findings, mode="additive", rejected=(), prior_runs=()):
        with open(FIXTURE, encoding="utf-8") as fh:
            doc = json.load(fh)
        doc["run"].update(target_path=self.target, n=2, mode=mode, prior_runs=list(prior_runs))
        doc["findings"] = copy.deepcopy(findings)
        doc["rejected"] = list(rejected)
        steps = [f["id"] for f in findings]
        doc["chains"] = [dict(doc["chains"][0], id=chain_id(steps), steps=steps)]
        with open(self.path, "w", encoding="utf-8") as fh:
            json.dump(doc, fh)

    def reply(self, text, name="s10a"):
        with open(os.path.join(self.work, "agents", name + ".json"), "w", encoding="utf-8") as fh:
            json.dump({"type": "security-scan:s10", "status": "ok", "text": text, "result": None,
                       "injection": [], "masked": False}, fh)

    def reset(self, findings):
        """A fresh document and work directory: no replies, no ledger."""
        self.write_doc(findings)
        for name in os.listdir(os.path.join(self.work, "agents")):
            os.remove(os.path.join(self.work, "agents", name))
        if os.path.exists(os.path.join(self.work, "s10-applied.json")):
            os.remove(os.path.join(self.work, "s10-applied.json"))

    def write_work(self, name, data):
        with open(os.path.join(self.work, name), "w", encoding="utf-8") as fh:
            json.dump(data, fh)

    def apply(self, *extra):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = mod.main([self.path, self.work] + list(extra))
        with open(self.path, encoding="utf-8") as fh:
            return code, out.getvalue(), json.load(fh)

    def byid(self, doc):
        return {f["id"]: f for f in doc["findings"]}


class TestVerdicts(Base):
    def test_apply_verified_appends_s10(self):
        self.reply("analysis\nID: %s\nVERIFIED\n\nID: %s\nVERIFIED\n" % (A_ID, B_ID))
        code, out, doc = self.apply()
        self.assertEqual(code, 0, out)
        a = self.byid(doc)[A_ID]
        self.assertEqual(a["verification"]["verified_by"], ["s6", "s10"])
        self.assertEqual(dict(a, verification=None), dict(self.a, verification=None))
        self.assertEqual(doc["chains"][0]["steps"], [A_ID, B_ID])

    def test_apply_corrected_line_start_recomputes_nothing(self):
        self.reply("ID: %s\nCORRECTED: line_start: cites 2 but the call starts on 1 -> 1\n"
                   "CORRECTED: line_end: too short -> 3\nID: %s\nVERIFIED\n" % (A_ID, B_ID))
        code, out, doc = self.apply()
        self.assertEqual(code, 0, out)
        a = self.byid(doc)[A_ID]
        self.assertEqual((a["line_start"], a["line_end"]), (1, 3))
        self.assertEqual(a["verification"]["corrections"],
                         [{"field": "line_start", "was": 2, "now": 1, "stage": "s10"},
                          {"field": "line_end", "was": 2, "now": 3, "stage": "s10"}])
        self.assertEqual(a["verification"]["verified_by"], ["s6", "s10"])
        self.assertEqual(a["cited_file_hashes"], self.a["cited_file_hashes"])
        self.assertEqual(doc["chains"][0]["id"], chain_id([A_ID, B_ID]))

    def test_apply_corrected_sink_symbol_recomputes_id(self):
        dup = {"id": A_ID + "-2", "title": "t", "file": "app.py", "line_start": 2, "reason_code": "DUPLICATE_OF",
               "reason": "same sink", "rejected_at_stage": "s5", "duplicate_of": A_ID, "cvss_vector": None}
        self.write_doc([self.a, self.b], rejected=[dup])
        self.reply("ID: %s\nCORRECTED: sink_symbol: the sink sits in handler -> \"handler\"\n"
                   "ID: %s\nVERIFIED\n" % (A_ID, B_ID))
        code, out, doc = self.apply()
        self.assertEqual(code, 0, out)
        new = finding_id("app.py", "CWE-89", "handler")
        a = self.byid(doc)[new]
        self.assertEqual((a["sink_symbol"], a["status"], a["first_seen_run"]), ("handler", "new", 2))
        self.assertEqual(doc["chains"][0]["steps"], [new, B_ID])
        self.assertEqual(doc["chains"][0]["id"], chain_id([new, B_ID]))
        self.assertEqual(doc["rejected"][0]["duplicate_of"], new)
        self.assertIn("id %s -> %s" % (A_ID, new), out)

    def test_recomputed_id_collision_takes_next_suffix(self):
        self.reply("ID: %s\nCORRECTED: sink_symbol: same function -> \"other\"\n"
                   "CORRECTED: cwe: command injection -> \"CWE-78\"\nID: %s\nVERIFIED\n" % (A_ID, B_ID))
        code, out, doc = self.apply()
        self.assertEqual(code, 0, out)
        self.assertEqual([f["id"] for f in doc["findings"]], [B_ID + "-2", B_ID])
        self.assertEqual(len(doc["coverage"]["truncation_notes"]), 1)

    def test_apply_rejected_moves_to_rejected(self):
        self.reply("ID: %s\nREJECTED: the query is bound upstream\nID: %s\nVERIFIED\n" % (A_ID, B_ID))
        code, out, doc = self.apply()
        self.assertEqual(code, 0, out)
        self.assertEqual([f["id"] for f in doc["findings"]], [B_ID])
        self.assertEqual(doc["rejected"], [{
            "id": A_ID, "title": "t", "file": "app.py", "line_start": 2, "reason_code": "FALSE_POSITIVE",
            "reason": "the query is bound upstream", "rejected_at_stage": "s10", "duplicate_of": None,
            "cvss_vector": CVSS, "sink_ref": "app.py:2", "cited_file_hashes": self.a["cited_file_hashes"]}])
        self.assertEqual(doc["chains"][0]["steps"], [B_ID])
        self.assertEqual(doc["chains"][0]["id"], chain_id([B_ID]))

    def test_rejected_bad_citation_is_hallucinated_ref(self):
        self.a["code_snippet"] = "db.execute(query)"  # fails the snippet pre-check
        self.write_doc([self.a, self.b])
        self.reply("ID: %s\nREJECTED: no such call\nID: %s\nREJECTED: not reachable\n" % (A_ID, B_ID))
        code, out, doc = self.apply()
        self.assertEqual(code, 0, out)
        self.assertEqual(doc["findings"], [])
        self.assertEqual(doc["chains"], [])
        first = doc["rejected"][0]
        self.assertEqual(first["reason_code"], "HALLUCINATED_REF")
        self.assertNotIn("cited_file_hashes", first)
        self.assertEqual(doc["rejected"][1]["reason_code"], "FALSE_POSITIVE")


class TestVerifiedByOnce(Base):
    def test_s10_never_listed_twice(self):
        seen = {"verdict": "TRUE_POSITIVE", "verified_by": ["s6", "s10"], "corrections": []}
        self.reset([dict(self.a, verification=dict(seen)), dict(self.b, verification=dict(seen))])
        self.reply('ID: %s\nVERIFIED\nID: %s\nCORRECTED: title: vague -> "Command injection"\n' % (A_ID, B_ID))
        code, out, doc = self.apply()
        self.assertEqual(code, 0, out)
        self.assertEqual({i: f["verification"]["verified_by"] for i, f in self.byid(doc).items()},
                         {A_ID: ["s6", "s10"], B_ID: ["s6", "s10"]})


class TestBlocks(Base):
    def test_missing_block_reported(self):
        self.reply("ID: %s\nVERIFIED\n" % A_ID)
        code, out, doc = self.apply()
        self.assertEqual(code, 0, out)
        self.assertIn("re-dispatch: %s" % B_ID, out.splitlines())
        self.assertEqual(self.byid(doc)[B_ID], self.b)
        self.assertEqual(self.byid(doc)[A_ID]["verification"]["verified_by"], ["s6", "s10"])

    def test_repeated_shared_or_mixed_block_reported(self):
        cases = {"repeated": "ID: {a}\nVERIFIED\nID: {a}\nREJECTED: no\n",
                 "shared header": "ID: {a}, {b}\nVERIFIED\n",
                 "shared block": "ID: {a}\n\nID: {b}\nVERIFIED\n",
                 "two outcomes": "ID: {a}\nVERIFIED\nREJECTED: no\nID: {b}\nCORRECTED: title: x -> \"y\"\nVERIFIED\n",
                 "no outcome": "ID: {a}\nlooks fine\nID: {b}\nVERIFIED!\n"}
        for label, text in cases.items():
            with self.subTest(label):
                self.reset([self.a, self.b])
                self.reply(text.format(a=A_ID, b=B_ID))
                code, out, doc = self.apply()
                self.assertEqual(code, 0, out)
                self.assertIn("re-dispatch: %s %s" % (A_ID, B_ID), out.splitlines())
                self.assertEqual(doc["findings"], [self.a, self.b])

    def test_markdown_decoration_around_keywords(self):
        rows = {"**ID:** x": "ID: x", "### ID: x": "ID: x", "- ID: x": "ID: x", "+ ID: x": "ID: x", "> __ID__: x": "ID: x",
                "**VERDICT:** CONFIRMED": "VERDICT: CONFIRMED", "**VERIFIED**": "VERIFIED", "- VERIFIED": "VERIFIED", "+ VERIFIED": "VERIFIED",
                "**VERIFIED.**": "VERIFIED.", "- VERIFIED.": "VERIFIED.",
                "VERIFIED — all checks pass": "VERIFIED — all checks pass", "IDs: x": "IDs: x",
                '**CORRECTED:** title: x -> "a_"': 'CORRECTED: title: x -> "a_"', "`CVSS:` 9.8": "CVSS: 9.8"}
        self.assertEqual({r: mod.plain(r) for r in rows}, rows)
        cases = {"bold": ('**ID:** {a}\n**VERIFIED**\n**ID:** {b}\n**CORRECTED:** title: vague -> "Login_"\n'
                          '- `CORRECTED:` root_cause: vague -> "matches *"\n', ("Login_", "matches *")),
                 "heading and list": ("### ID: {a}\n**VERIFIED.**\n- ID: {b}\nVERIFIED — all checks pass\n",
                                      (self.b["title"], self.b["root_cause"]))}
        for label, (text, fixed) in cases.items():
            with self.subTest(label):
                self.reset([self.a, self.b])
                self.reply(text.format(a=A_ID, b=B_ID))
                code, out, doc = self.apply()
                self.assertEqual(code, 0, out)
                self.assertNotIn("re-dispatch", out)
                f = self.byid(doc)
                self.assertEqual([f[i]["verification"]["verified_by"] for i in (A_ID, B_ID)], [["s6", "s10"]] * 2)
                self.assertEqual((f[B_ID]["title"], f[B_ID]["root_cause"]), fixed)

    def test_corrected_value_scanned_from_the_right(self):
        self.reply("ID: %s\nCORRECTED: title: says a -> b -> \"Shell call -> injection\"\n"
                   "ID: %s\nCORRECTED: title: fine -> \"New\"\nCORRECTED: root_cause: vague -> not json\n" % (A_ID, B_ID))
        code, out, doc = self.apply()
        self.assertEqual(code, 0, out)
        self.assertEqual(self.byid(doc)[A_ID]["title"], "Shell call -> injection")
        # one unparsable line holds back the whole block
        self.assertEqual(self.byid(doc)[B_ID], self.b)
        self.assertIn("%s: CORRECTED not applied: root_cause: vague -> not json" % B_ID, out)
        self.assertIn("re-dispatch: %s" % B_ID, out.splitlines())

    def test_rerun_applies_each_block_once(self):
        self.reply("ID: %s\nVERIFIED\n" % A_ID, name="first")
        self.apply()
        self.reply("ID: %s\nCORRECTED: sink_symbol: moved -> \"handler\"\n" % B_ID, name="again")
        code, out, doc = self.apply()
        self.assertEqual(code, 0, out)
        new = finding_id("app.py", "CWE-78", "handler")
        self.assertNotIn("re-dispatch", out)
        self.assertEqual(self.byid(doc)[A_ID]["verification"]["verified_by"], ["s6", "s10"])
        self.assertEqual(self.byid(doc)[new]["verification"]["verified_by"], ["s6", "s10"])
        code, out, again = self.apply()
        self.assertEqual((code, again), (0, doc))
        self.assertNotIn("re-dispatch", out)

    def test_conflicting_blocks_wait_for_the_redispatch(self):
        self.reply("ID: %s\nVERIFIED\nID: %s\nVERIFIED\n" % (A_ID, B_ID), name="one")
        self.reply("ID: %s\nREJECTED: unreachable\nID: %s\nVERIFIED\n" % (B_ID, A_ID), name="two")
        code, out, doc = self.apply()
        self.assertEqual(code, 0, out)
        self.assertIn("re-dispatch: %s" % B_ID, out.splitlines())  # agreeing blocks for A apply
        self.assertEqual(self.byid(doc)[B_ID], self.b)
        self.assertEqual(self.byid(doc)[A_ID]["verification"]["verified_by"], ["s6", "s10"])
        # the blocks a re-dispatch was issued over no longer count: only the new reply decides
        self.reply("ID: %s\nREJECTED: unreachable\n" % B_ID, name="three")
        code, out, doc = self.apply()
        self.assertEqual(code, 0, out)
        self.assertNotIn("re-dispatch", out)
        self.assertEqual([r["id"] for r in doc["rejected"]], [B_ID])


class TestSkipAndHistory(Base):
    def test_skip_listed_finding_stamped_unless_its_precheck_fails(self):
        self.a["verification"]["verified_by"] = ["s6", "s10"]
        self.b["code_snippet"] = "os.system(y)"  # fails the pre-check, which voids the skip
        self.write_doc([self.a, self.b])
        self.write_work("s10-skip.json", [A_ID, B_ID])
        self.write_work("s5.json", {"restored": [self.a, self.b]})
        for _ in range(2):
            code, out, doc = self.apply()
            self.assertEqual(code, 0, out)
            self.assertEqual(self.byid(doc)[A_ID]["verification"]["verified_by"],
                             ["s6", "s10", "s10-skipped-unchanged"])
            self.assertEqual(doc["coverage"]["stage_counts"]["s10_skipped_unchanged"], 1)
            self.assertIn("re-dispatch: %s" % B_ID, out.splitlines())

    def test_voided_restore_goes_to_fresh_s6(self):
        prior = {"field": "title", "was": "x", "now": "t", "stage": "s10"}
        self.a["verification"].update(verified_by=["s6", "s10"], corrections=[prior])
        self.a["status"] = "carried"
        self.b["verification"]["verified_by"] = ["s6", "s10"]
        self.write_doc([self.a, self.b])
        self.write_work("s5.json", {"restored": [self.a, self.b], "survivors": [], "rejected": []})
        self.reply("ID: %s\nCORRECTED: sink_ref: the call is on line 2 -> \"app.py:1\"\n"
                   "ID: %s\nCORRECTED: line_end: x -> 6\n" % (A_ID, B_ID))
        code, out, doc = self.apply()
        self.assertEqual(code, 0, out)
        a, b = self.byid(doc)[A_ID], self.byid(doc)[B_ID]
        self.assertEqual(a["verification"], {"verdict": "TRUE_POSITIVE", "verified_by": ["s10"], "corrections": [
            {"field": "sink_ref", "was": "app.py:2", "now": "app.py:1", "stage": "s10"}]})
        self.assertEqual(b["verification"]["verified_by"], ["s6", "s10"])
        self.assertIn("fresh s6: %s" % A_ID, out.splitlines())
        code, out, again = self.apply()  # a re-run still names the voided restore
        self.assertEqual((code, again), (0, doc))
        self.assertIn("fresh s6: %s" % A_ID, out.splitlines())

    def test_s7_also_seen_at_voids_skip(self):
        self.write_work("s10-skip.json", [A_ID, B_ID])
        self.write_work("s5.json", {"restored": [self.a, self.b]})
        self.b["also_seen_at"] = ["app.py:5"]  # s7 collapsed a new location into the restored record
        self.write_doc([self.a, self.b])
        code, out, doc = self.apply()
        self.assertEqual(code, 0, out)
        self.assertEqual(self.byid(doc)[B_ID]["verification"]["verified_by"], ["s6"])
        self.assertEqual(doc["coverage"]["stage_counts"]["s10_skipped_unchanged"], 1)
        self.assertIn("re-dispatch: %s" % B_ID, out.splitlines())

    def test_history_required_when_prior_runs_listed(self):
        mem = os.path.join(self.tmp.name, "memory")
        os.makedirs(os.path.join(mem, "run-1"))
        with open(os.path.join(mem, "run-1", "findings.json"), "w", encoding="utf-8") as fh:
            fh.write("{not json")
        self.write_doc([self.a, self.b], prior_runs=[{"n": 1, "date": "2026-11-01", "findings_count": 1}])
        self.reply("ID: %s\nVERIFIED\nID: %s\nVERIFIED\n" % (A_ID, B_ID))
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            for extra in ([], ["--history", os.path.join(self.tmp.name, "nowhere")], ["--history", mem]):
                with self.subTest(extra=extra):
                    code, out, doc = self.apply(*extra)
                    self.assertEqual(code, 2, out)
                    self.assertEqual(doc["findings"], [self.a, self.b])
        self.assertIn("no prior findings.json", err.getvalue())
        with open(os.path.join(mem, "run-1", "findings.json"), "w", encoding="utf-8") as fh:
            json.dump({"findings": [], "rejected": []}, fh)
        self.assertEqual(self.apply("--history", mem)[0], 0)

    def test_apparently_fixed_and_status_from_history(self):
        mem = os.path.join(self.tmp.name, "memory")
        gone, handler = finding_id("app.py", "CWE-89", "gone"), finding_id("app.py", "CWE-89", "handler")
        for n, ids in ((1, [gone, handler]), (2, [gone])):
            os.makedirs(os.path.join(mem, "run-%d" % n))
            recs = [finding(self.target, "CWE-89", i, 2, "x", id=i, first_seen_run=1) for i in ids]
            with open(os.path.join(mem, "run-%d" % n, "findings.json"), "w", encoding="utf-8") as fh:
                json.dump({"run": {"mode": "additive"}, "findings": recs, "rejected": []}, fh)
        self.reply("ID: %s\nCORRECTED: sink_symbol: x -> \"handler\"\nID: %s\nVERIFIED\n" % (A_ID, B_ID))
        code, out, doc = self.apply("--history", mem)
        self.assertEqual(code, 0, out)
        h = self.byid(doc)[handler]
        self.assertEqual((h["status"], h["first_seen_run"]), ("regressed", 1))
        self.assertEqual(doc["run"]["apparently_fixed"], [gone])

    def test_apparently_fixed_leaves_out_fixed_and_moved(self):
        mem = os.path.join(self.tmp.name, "memory")
        gone, fixed, old = (finding_id("app.py", "CWE-89", s) for s in ("gone", "fixed", "old"))
        os.makedirs(os.path.join(mem, "run-1"))
        recs = [finding(self.target, "CWE-89", i, 2, "x", id=i) for i in (gone, fixed, old)]
        with open(os.path.join(mem, "run-1", "findings.json"), "w", encoding="utf-8") as fh:
            json.dump({"run": {"mode": "additive"}, "findings": recs, "rejected": []}, fh)
        self.write_doc([dict(self.a, moved_from=old), self.b])
        with open(self.path, encoding="utf-8") as fh:
            doc = json.load(fh)
        doc["run"]["fixed"] = [{"id": fixed, "title": "t", "reason": "guarded"}]
        with open(self.path, "w", encoding="utf-8") as fh:
            json.dump(doc, fh)
        self.reply("ID: %s\nVERIFIED\nID: %s\nVERIFIED\n" % (A_ID, B_ID))
        code, out, doc = self.apply("--history", mem)
        self.assertEqual((code, doc["run"]["apparently_fixed"]), (0, [gone]), out)

    def test_apparently_fixed_leaves_out_an_earlier_runs_fixed_until_reported_again(self):
        mem = os.path.join(self.tmp.name, "memory")
        closed, back = (finding_id("app.py", "CWE-89", s) for s in ("closed", "back"))
        # run 1 reports both, run 2's fix-checks fix both, run 3 reports back again
        for n, (ids, fixed) in {1: ([closed, back], []), 2: ([], [closed, back]), 3: ([back], [])}.items():
            os.makedirs(os.path.join(mem, "run-%d" % n))
            recs = [finding(self.target, "CWE-89", i, 2, "x", id=i) for i in ids]
            run = {"mode": "incremental", "fixed": [{"id": i, "title": "t", "reason": "guarded"} for i in fixed]}
            with open(os.path.join(mem, "run-%d" % n, "findings.json"), "w", encoding="utf-8") as fh:
                json.dump({"run": run, "findings": recs, "rejected": []}, fh)
        self.reply("ID: %s\nVERIFIED\nID: %s\nVERIFIED\n" % (A_ID, B_ID))
        code, out, doc = self.apply("--history", mem)
        self.assertEqual((code, doc["run"]["apparently_fixed"]), (0, [back]), out)

    def test_fresh_mode_ignores_history(self):
        mem = os.path.join(self.tmp.name, "memory")
        os.makedirs(os.path.join(mem, "run-1"))
        with open(os.path.join(mem, "run-1", "findings.json"), "w", encoding="utf-8") as fh:
            json.dump({"findings": [finding(self.target, "CWE-89", "gone", 2, "x")], "rejected": []}, fh)
        self.write_doc([self.a, self.b], mode="fresh")
        self.reply("ID: %s\nVERIFIED\nID: %s\nVERIFIED\n" % (A_ID, B_ID))
        code, out, doc = self.apply("--history", mem)
        self.assertEqual((code, doc["run"]["apparently_fixed"]), (0, []))


class TestCapturedReply(Base):
    def test_captured_structural_correction_applies(self):
        with open(os.path.join(self.target, "secrets.py"), "wb") as fh:
            fh.write(b"a = 1\nb = 2\nc = 3\n")
        # `token:` in the prose made the masker swallow the rest of the line, value included
        text = ("ID: %s\nCORRECTED: sink_ref: the token: lookup sits in secrets.py -> \"secrets.py:3\"\n"
                "ID: %s\nVERIFIED\n" % (A_ID, B_ID))
        capture.record(self.work, "PreToolUse", {"agent_type": "security-scan:s10", "agent_id": "s10x",
                                                 "description": "", "text": text, "transcript_path": None})
        code, out, doc = self.apply()
        self.assertEqual(code, 0, out)
        a = self.byid(doc)[A_ID]
        self.assertEqual(a["sink_ref"], "secrets.py:3")
        self.assertEqual([h["path"] for h in a["cited_file_hashes"]], ["app.py", "secrets.py"])


class TestExit(Base):
    def test_correction_failing_the_schema_is_not_applied(self):
        self.reply("ID: %s\nCORRECTED: confidence.score: overstated -> 7\nID: %s\nVERIFIED\n" % (A_ID, B_ID))
        code, out, doc = self.apply()
        self.assertEqual(code, 0, out)
        self.assertEqual(self.byid(doc)[A_ID], self.a)
        self.assertIn("re-dispatch: %s" % A_ID, out.splitlines())
        self.assertIn("%s: CORRECTED not applied: /findings/%s/confidence/score" % (A_ID, A_ID), out)

    def test_validation_failure_exits_1(self):
        mem = os.path.join(self.tmp.name, "memory")
        os.makedirs(os.path.join(mem, "run-1"))
        bogus = dict(self.a, id="not-an-id")  # a malformed prior id lands in run.apparently_fixed
        with open(os.path.join(mem, "run-1", "findings.json"), "w", encoding="utf-8") as fh:
            json.dump({"findings": [bogus], "rejected": []}, fh)
        self.reply("ID: %s\nVERIFIED\nID: %s\nVERIFIED\n" % (A_ID, B_ID))
        code, out, doc = self.apply("--history", mem)
        self.assertEqual(code, 1, out)
        self.assertEqual(doc["run"]["apparently_fixed"], ["not-an-id"])
        self.assertIn("/run/apparently_fixed/0", out)

    def test_bad_input_exits_2(self):
        with open(self.path, "w", encoding="utf-8") as fh:
            json.dump({"findings": []}, fh)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(self.apply()[0], 2)
            self.assertEqual(mod.main([self.path + ".missing", self.work]), 2)


class TestOutputPath(Base):
    def test_symlinked_output_refused(self):
        with open(self.path, encoding="utf-8") as fh:
            before = fh.read()
        self.reply("ID: %s\nVERIFIED\nID: %s\nVERIFIED\n" % (A_ID, B_ID))
        for linked in (os.path.dirname(self.path), self.path, self.path + ".tmp"):
            with self.subTest(linked=linked):
                err = io.StringIO()
                with mock.patch("os.path.islink", lambda p: os.path.abspath(p) == os.path.abspath(linked)), \
                        contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(mod.main([self.path, self.work]), 2)
                self.assertIn("symlink", err.getvalue())
                with open(self.path, encoding="utf-8") as fh:
                    self.assertEqual(fh.read(), before)
                self.assertFalse(os.path.exists(self.path + ".tmp"))

    def test_real_symlink_refused_and_stale_tmp_replaced(self):
        with open(self.path + ".tmp", "w", encoding="utf-8") as fh:
            fh.write("stale")
        self.reply("ID: %s\nVERIFIED\nID: %s\nVERIFIED\n" % (A_ID, B_ID))
        self.assertEqual(self.apply()[0], 0)
        self.assertFalse(os.path.exists(self.path + ".tmp"))
        victim = os.path.join(self.tmp.name, "victim.txt")
        with open(victim, "w", encoding="utf-8") as fh:
            fh.write("keep")
        try:
            os.symlink(victim, self.path + ".tmp")
        except (OSError, NotImplementedError) as exc:
            self.skipTest("this platform cannot create symlinks (%s)" % exc)
        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(mod.main([self.path, self.work]), 2)
        with open(victim, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "keep")


if __name__ == "__main__":
    unittest.main()
