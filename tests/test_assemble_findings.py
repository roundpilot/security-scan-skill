#!/usr/bin/env python3
"""Test suite for assets/assemble_findings.py."""
import contextlib
import copy
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ASSETS = os.path.join(os.path.dirname(HERE), "skills", "security-scan", "assets")
sys.path.insert(0, ASSETS)

import assemble_findings as mod  # noqa: E402
import file_hash  # noqa: E402
import prefilter  # noqa: E402
from check_snippets_match_source import skip_set  # noqa: E402
from finding_id import chain_id, finding_id  # noqa: E402

CLI = os.path.join(ASSETS, "assemble_findings.py")
VALIDATOR = os.path.join(ASSETS, "validate_findings.py")
FIXTURE = os.path.join(HERE, "fixtures", "valid-1.2.json")
APP = b"def run(q):\n    db.execute(q)\n\n\ndef other(x):\n    os.system(x)\n\n\ndef third(p):\n    return open(p).read()\n"
LIB = b"def entry(req):\n    db.execute(req.args['q'])\n"
CVSS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
LOW = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N"
SEV = {"likelihood": "high", "impact": "high", "overall": "high"}
COVERAGE = {"chunks_planned": 2, "chunks_completed": 2, "lenses_run": ["logic-bug"], "lenses_skipped": [],
            "truncation_notes": []}
A = finding_id("app.py", "CWE-89", "run")
B = finding_id("app.py", "CWE-78", "other")
C = finding_id("app.py", "CWE-22", "third")
L = finding_id("lib.py", "CWE-89", "entry")


def cand(cwe, sym, line, file="app.py", **kw):
    c = {"file": file, "line_start": line, "line_end": line, "vuln_class": "injection", "cwe": cwe, "title": "t",
         "impact": "i", "description": "d", "exploit_scenario": "e", "preconditions": [], "recommendation": "r",
         "code_snippet": "s", "source_ref": "%s:%d" % (file, line), "sink_ref": "%s:%d" % (file, line),
         "sink_symbol": sym, "intended_behavior": "i", "root_cause": "r", "lens": "l", "threat_ids": [],
         "confidence": {"score": 0.9, "reason": "r"}, "severity": dict(SEV)}
    c.update(kw)
    return c


def survivor(cwe, sym, line, **kw):
    c = cand(cwe, sym, line, **kw)
    c["id"] = finding_id(c["file"], c["cwe"], c["sink_symbol"])
    return c


def hashes(target, *paths):
    return [{"path": p, "sha256": h} for p, h in file_hash.hash_files(target, list(paths))]


def restored(target, cwe, sym, line, **kw):
    """A prior run's confirmed record as s5 restores it whole."""
    r = survivor(cwe, sym, line)
    r.update(cvss_vector=CVSS, also_seen_at=[], status="carried", first_seen_run=1,
             cited_file_hashes=hashes(target, "app.py"),
             verification={"verdict": "TRUE_POSITIVE", "verified_by": ["s6", "s10"], "corrections": []})
    r.update(kw)
    return r


def block(fid, verdict="TRUE_POSITIVE", conf=8, cvss=CVSS, reason="reached from GET /q"):
    return "ID: %s\nVERDICT: %s (confidence: %s/10) — %s\nCVSS: %s\n" % (fid, verdict, conf, reason, cvss)


def chain(steps):
    return {"title": "c", "steps": list(steps), "severity": "high", "cvss_vector": CVSS, "blocking_controls": [],
            "narrative": "n", "poc_generated": False, "poc_path": None}


def byid(doc):
    return {f["id"]: f for f in doc["findings"]}


def errors(doc):
    return mod._errors(doc, mod._load(mod.SCHEMA))


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.target, self.work = os.path.join(tmp.name, "repo"), os.path.join(tmp.name, "work")
        self.out = os.path.join(tmp.name, "out", "findings.json")
        os.makedirs(self.target)
        os.makedirs(os.path.join(self.work, "agents"))
        for name, body in (("app.py", APP), ("lib.py", LIB)):
            with open(os.path.join(self.target, name), "wb") as fh:
                fh.write(body)
        self.write("scan-prep.json", {"files": [{"path": "app.py", "class": "source", "lines": 10},
                                                {"path": "lib.py", "class": "source", "lines": 2}],
                                      "history_leads": []})
        with open(FIXTURE, encoding="utf-8") as fh:
            self.run_ = json.load(fh)["run"]
        for key in ("fixed", "apparently_fixed"):
            del self.run_[key]
        self.run_.update(target_path=self.target, n=2)

    def write(self, name, data):
        with open(os.path.join(self.work, name), "w", encoding="utf-8") as fh:
            json.dump(data, fh)

    def s5(self, survivors=(), restored=(), rejected=(), failed=(), **fixcheck):
        self.write("s5.json", dict({"survivors": list(survivors), "rejected": list(rejected),
                                    "restored": list(restored), "groups": [[s["id"]] for s in survivors],
                                    "failed_agents": list(failed)}, **fixcheck))

    def agent(self, name, kind, **rec):
        self.write(os.path.join("agents", name + ".json"),
                   dict({"type": "security-scan:" + kind, "status": "ok", "injection": [], "masked": False}, **rec))

    def reply(self, text, name="s6a"):
        self.agent(name, "s6", text=text, result=None)

    def s4(self, name, cands=(), controls=(), examined=1):
        self.agent(name, "s4", text="", result={"candidates": list(cands), "positive_controls": list(controls),
                                                 "files_examined": examined, "held_back": ""})

    def assemble(self, merges=(), chains=(), controls=(), **kw):
        return mod.assemble(self.work, copy.deepcopy(self.run_), copy.deepcopy(list(merges)),
                            copy.deepcopy(list(chains)), list(controls), copy.deepcopy(COVERAGE), **kw)

    def cli(self, merges=(), chains=(), s6_failed=()):
        args = [self.work]
        s8 = chains if isinstance(chains, dict) else list(chains)
        for flag, data in (("run", self.run_), ("s7", list(merges)), ("s8", s8), ("coverage", COVERAGE)):
            self.write(flag + ".json", data)
            args += ["--" + flag, os.path.join(self.work, flag + ".json")]
        if s6_failed:
            args += ["--s6-failed", ",".join(s6_failed)]
        p = subprocess.run([sys.executable, "-I", CLI] + args + ["--out", self.out], capture_output=True, text=True)
        return p.returncode, p.stdout + p.stderr


class S6(Base):
    def test_parse_single_and_group_blocks(self):
        single = "INJECTION: app.py:3\nI read app.py and its callers.\n" + block(A)
        self.assertEqual(mod.parse_s6(single), {A: {"verdict": "TRUE_POSITIVE", "confidence": 8,
                                                    "reason": "reached from GET /q", "cvss": CVSS}})
        bad_cvss = "ID: %s\nVERDICT: TRUE_POSITIVE (confidence: 8/10) — r\nCVSS: CVSS:3.1/AV:N\n" % L
        shared = "ID: %s\nID: %s\nVERDICT: TRUE_POSITIVE (confidence: 9/10) — r\nCVSS: %s\n" % (L + "-2", L + "-3", CVSS)
        group = (block(A) + "\nnotes on the next sibling\n" + block(B, "FALSE_POSITIVE", 9, LOW, "allow-listed")
                 + block(C) + block(C) + bad_cvss + shared)
        got = mod.parse_s6(group)
        self.assertEqual(got[A]["cvss"], CVSS)
        self.assertEqual(got[B], {"verdict": "FALSE_POSITIVE", "confidence": 9, "reason": "allow-listed", "cvss": LOW})
        self.assertEqual({i: got[i] for i in (C, L, L + "-2", L + "-3")}, dict.fromkeys((C, L, L + "-2", L + "-3")))
        self.assertEqual(mod.parse_s6("VERDICT: TRUE_POSITIVE (confidence: 8/10) — r\nCVSS: %s\n" % CVSS), {})

    def test_parse_markdown_decorated_blocks(self):
        text = ("**ID:** %s\nVERDICT: first I traced the caller\n**VERDICT:** TRUE_POSITIVE (confidence: 8/10) — r\n"
                "**CVSS:** `%s` (9.8 Critical)\n### ID: %s\n- VERDICT: FALSE_POSITIVE (confidence: 9/10) — allow-listed\n"
                "- CVSS: %s — 4.3\n" % (A, CVSS, B, LOW))
        self.assertEqual(mod.parse_s6(text), {
            A: {"verdict": "TRUE_POSITIVE", "confidence": 8, "reason": "r", "cvss": CVSS},
            B: {"verdict": "FALSE_POSITIVE", "confidence": 9, "reason": "allow-listed", "cvss": LOW}})

    def test_missing_block_listed_for_redispatch(self):
        self.s5([survivor("CWE-89", "run", 2), survivor("CWE-78", "other", 6), survivor("CWE-22", "third", 10)])
        self.reply(block(A) + block(B) + block(B))  # B repeated, C missing
        with self.assertRaises(mod.Pending) as cm:
            self.assemble()
        self.assertEqual(cm.exception.ids, [B, C])
        code, out = self.cli()
        self.assertEqual(code, 3, out)
        self.assertIn("re-dispatch: %s %s" % (B, C), out)
        self.assertFalse(os.path.exists(self.out))
        self.reply(block(B) + block(C), "s6b")  # the re-dispatch reply decides; the repeated block stops counting
        self.assertEqual(sorted(byid(self.assemble())), sorted([A, B, C]))
        self.reply(block(A, "FALSE_POSITIVE"), "s6c")  # conflicts with s6a
        with self.assertRaises(mod.Pending) as cm:
            self.assemble()
        self.assertEqual(cm.exception.ids, [A])
        self.reply(block(A, "FALSE_POSITIVE"), "s6d")
        self.assertEqual(self.assemble()["rejected"][0]["id"], A)

    def test_false_positive_goes_to_rejected_with_cvss(self):
        self.s5([survivor("CWE-89", "run", 2, source_ref="lib.py:2"), survivor("CWE-78", "other", 6)])
        self.reply(block(A, "FALSE_POSITIVE", 9, LOW, "allow-listed") + block(B, conf=6, reason="weak trace"))
        doc = self.assemble()
        self.assertEqual(doc["findings"], [])
        fp, low = doc["rejected"]
        self.assertEqual(fp, {"id": A, "title": "t", "file": "app.py", "line_start": 2, "reason_code": "FALSE_POSITIVE",
                              "reason": "allow-listed", "rejected_at_stage": "s6", "duplicate_of": None,
                              "cvss_vector": LOW, "sink_ref": "app.py:2",
                              "cited_file_hashes": hashes(self.target, "app.py", "lib.py")})
        self.assertEqual((low["id"], low["reason_code"], low["rejected_at_stage"], low["cvss_vector"]),
                         (B, "LOW_CONFIDENCE", "s6", CVSS))
        self.assertIn("weak trace", low["reason"])
        self.assertNotIn("sink_ref", low)
        self.assertEqual(errors(doc), [])
        self.s5([survivor("CWE-89", "run", 2, source_ref="gone.py:1")])  # an unhashable cite fails like a finding's
        with self.assertRaisesRegex(ValueError, "%s: cited_file_hashes" % A):
            self.assemble()

    def test_s6_appended_to_verified_by(self):
        self.s5([survivor("CWE-89", "run", 2), survivor("CWE-78", "other", 6, status="carried", first_seen_run=1)])
        self.reply(block(A, conf=7) + block(B, cvss=LOW))
        f = byid(self.assemble())
        self.assertEqual(f[A]["verification"], {"verdict": "TRUE_POSITIVE", "verified_by": ["s6"], "corrections": []})
        self.assertEqual((f[A]["cvss_vector"], f[A]["status"], f[A]["first_seen_run"]), (CVSS, "new", 2))
        self.assertEqual((f[B]["cvss_vector"], f[B]["status"], f[B]["first_seen_run"]), (LOW, "carried", 1))

    def test_cited_file_hashes_filled(self):
        self.s5([survivor("CWE-89", "run", 2, source_ref="lib.py:2")])
        self.reply(block(A))
        self.assertEqual(self.assemble()["findings"][0]["cited_file_hashes"], hashes(self.target, "app.py", "lib.py"))
        self.s5([survivor("CWE-89", "run", 2, source_ref="gone.py:1")])
        with self.assertRaises(ValueError):
            self.assemble()

    def test_output_validates(self):
        ctl = {"title": "Parameterised queries", "description": "d", "file_refs": ["lib.py"]}
        self.s4("a1", [cand("CWE-89", "run", 2), cand("CWE-78", "other", 6), cand("CWE-89", "run", 2, title="again")],
                [ctl], 3)
        self.s4("a2", [cand("CWE-22", "third", 10, confidence={"score": 0.2, "reason": "r"})],
                [dict(ctl, masked=True), dict(ctl, title="Escaped output")], 4)
        prefilter.run(self.work, self.target)
        self.reply(block(A) + block(B))
        self.write("s10-applied.json", {"applied": [A], "fresh_s6": [], "superseded": {}})
        code, out = self.cli(chains=[chain([A, B])])
        self.assertEqual(code, 0, out)
        p = subprocess.run([sys.executable, "-I", VALIDATOR, self.out], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout)
        with open(self.out, encoding="utf-8") as fh:
            doc = json.load(fh)
        self.assertEqual((doc["schema_version"], doc["run"]["fixed"], doc["run"]["apparently_fixed"]), ("1.2", [], []))
        self.assertEqual({i: f["severity"] for i, f in byid(doc).items()}, {A: SEV, B: SEV})
        cov = doc["coverage"]
        self.assertEqual(cov["stage_counts"], {"raw": 4, "filtered": 2, "verified": 2, "deduped": 2,
                                               "s10_skipped_unchanged": 0})
        self.assertEqual((cov["files_in_scope"], cov["files_examined"], cov["deep_dived_total"],
                          cov["attack_surface_total"]), (2, 7, None, None))
        self.assertEqual(doc["positive_controls"], [ctl, dict(ctl, title="Escaped output")])
        self.assertEqual(doc["chains"][0]["id"], chain_id([A, B]))
        self.assertEqual(sorted(r["reason_code"] for r in doc["rejected"]), ["DUPLICATE_OF", "LOW_CONFIDENCE"])
        self.assertFalse(os.path.exists(os.path.join(self.work, "s10-applied.json")))

    def test_symlinked_output_refused(self):
        self.s4("a1", [cand("CWE-89", "run", 2)])
        prefilter.run(self.work, self.target)
        self.reply(block(A))
        args = [self.work]
        for flag, data in (("run", self.run_), ("s7", []), ("s8", []), ("coverage", COVERAGE)):
            self.write(flag + ".json", data)
            args += ["--" + flag, os.path.join(self.work, flag + ".json")]
        args += ["--out", self.out]
        os.makedirs(os.path.dirname(self.out))
        with open(self.out + ".tmp", "w", encoding="utf-8") as fh:
            fh.write("stale")
        for linked in (os.path.dirname(self.out), self.out, self.out + ".tmp"):
            with self.subTest(linked=linked):
                err = io.StringIO()
                with mock.patch("os.path.islink", lambda p: os.path.abspath(p) == os.path.abspath(linked)), \
                        contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(mod.main(args), 2)
                self.assertIn("symlink", err.getvalue())
                self.assertFalse(os.path.exists(self.out))
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(mod.main(args), 0)
        self.assertEqual((os.path.exists(self.out), os.path.exists(self.out + ".tmp")), (True, False))

    def test_missing_severity_is_an_error(self):
        self.s5([dict(survivor("CWE-89", "run", 2), severity={"likelihood": "high"})])
        self.reply(block(A))
        os.makedirs(os.path.dirname(self.out))
        for path in (self.out, os.path.join(self.work, "s10-applied.json")):
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("previous")
        code, out = self.cli()
        self.assertEqual(code, 1, out)
        self.assertIn("/findings/0/severity", out)
        for path in (self.out, os.path.join(self.work, "s10-applied.json")):  # an invalid document writes nothing
            with open(path, encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "previous")
        self.assertFalse(os.path.exists(self.out + ".tmp"))

    def test_s6_failed_twice_rejected(self):
        self.s5([survivor("CWE-89", "run", 2), survivor("CWE-78", "other", 6), survivor("CWE-22", "third", 10)])
        self.reply(block(A))  # B and C have no block
        with self.assertRaises(mod.Pending) as cm:
            self.assemble(s6_failed=[B])
        self.assertEqual(cm.exception.ids, [C])
        doc = self.assemble(s6_failed=[B, C, A])  # A has a verdict, so the flag leaves it alone
        self.assertEqual(list(byid(doc)), [A])
        rej = {r["id"]: r for r in doc["rejected"]}
        self.assertEqual(sorted(rej), sorted([B, C]))
        self.assertEqual({(r["reason_code"], r["rejected_at_stage"], r["reason"], r["cvss_vector"])
                          for r in rej.values()},
                         {("LOW_CONFIDENCE", "s6", "s6 could not verify (dispatch failed twice)", None)})
        (note,) = doc["coverage"]["truncation_notes"]
        self.assertIn(B, note)
        self.assertIn(C, note)
        self.assertEqual(errors(doc), [])
        with self.assertRaisesRegex(ValueError, "0{16}"):
            self.assemble(s6_failed=["0" * 16])
        code, out = self.cli(s6_failed=[B, C])
        self.assertEqual(code, 0, out)

    def test_s8_drops_positive_controls(self):
        ctl = {"title": "Parameterised queries", "description": "d", "file_refs": ["lib.py"]}
        self.s4("a1", [], [ctl, dict(ctl, title="Escaped output")])
        self.s5([survivor("CWE-89", "run", 2)])
        self.reply(block(A))
        code, out = self.cli(chains={"chains": [chain([A])], "drop_positive_controls": ["Escaped output"]})
        self.assertEqual(code, 0, out)
        with open(self.out, encoding="utf-8") as fh:
            doc = json.load(fh)
        self.assertEqual(doc["positive_controls"], [ctl])
        self.assertEqual(doc["chains"][0]["steps"], [A])
        with self.assertRaisesRegex(ValueError, "No such control"):
            self.assemble(drop_controls=["No such control"])
        code, out = self.cli(chains={"chains": [], "drop_positive_controls": "Escaped output"})
        self.assertEqual(code, 2, out)

    def test_ledger_totals_fill_coverage(self):
        self.s5([survivor("CWE-89", "run", 2)])
        self.reply(block(A))
        self.s4("a1", examined=2)
        self.s4("a2", examined=2)  # both read app.py and lib.py: two distinct files, not four
        self.write("ledger-totals.json", {"deep_dived_total": 3, "attack_surface_total": 8, "files_examined": 2})
        doc = self.assemble()
        self.assertEqual((doc["coverage"]["deep_dived_total"], doc["coverage"]["attack_surface_total"],
                          doc["coverage"]["files_examined"]), (3, 8, 2))
        self.assertEqual(errors(doc), [])

    def test_restored_history_finding_rehashed_at_its_repinned_commit(self):
        def git(*args):
            return subprocess.run(["git", "-C", self.target, "-c", "core.autocrlf=false", "-c", "user.name=t",
                                   "-c", "user.email=t@example.invalid"] + list(args),
                                  check=True, capture_output=True, text=True).stdout.strip()
        git("init", "-q")
        git("add", "-A")
        git("commit", "-qm", "old")
        old = git("rev-parse", "HEAD")
        with open(os.path.join(self.target, "app.py"), "ab") as fh:
            fh.write(b"# rebased\n")
        git("commit", "-qam", "new")
        new = git("rev-parse", "HEAD")

        def at(commit):
            return [{"path": p, "sha256": h} for p, h in file_hash.hash_files(self.target, ["app.py"], commit)]
        # prefilter's history_repin moved the restored record to new; its hashes are still old's
        self.s5([], restored=[restored(self.target, "CWE-89", "run", 2, commit=new, secret_hash8="0badf00d",
                                       cited_file_hashes=at(old))])
        self.assertNotEqual(at(old), at(new))
        self.assertEqual(byid(self.assemble())[A]["cited_file_hashes"], at(new))

    def test_history_findings_keep_their_hashes_when_their_commit_is_gone(self):
        gone, kept = "0" * 40, [{"path": "app.py", "sha256": "ab" * 32}]  # self.target is no git repo
        carried = restored(self.target, "CWE-89", "run", 2, commit=gone, secret_hash8="0badf00d", cited_file_hashes=kept)
        checked = restored(self.target, "CWE-78", "other", 6, commit=gone, secret_hash8="0badf00d", cited_file_hashes=kept,
                           fix_check={"verdict": "inconclusive", "overridden": False, "reason": "rotation is outside"})
        self.s5([], restored=[carried], fixchecked=[checked])
        code, out = self.cli()
        self.assertEqual(code, 0, out)
        with open(self.out, encoding="utf-8") as fh:
            self.assertEqual({f["id"]: f["cited_file_hashes"] for f in json.load(fh)["findings"]}, {A: kept, B: kept})
        # with no hashes to keep it still fails
        self.s5([], restored=[{k: v for k, v in carried.items() if k != "cited_file_hashes"}])
        with self.assertRaisesRegex(ValueError, "%s: cited_file_hashes" % A):
            self.assemble()

    def test_fixcheck_failed_carried_and_noted(self):
        self.s5([], restored=[restored(self.target, "CWE-89", "run", 2)], fixcheck_failed=[A])
        doc = self.assemble()
        self.assertEqual(list(byid(doc)), [A])
        (note,) = doc["coverage"]["truncation_notes"]
        self.assertIn("fix-check", note)
        self.assertIn(A, note)

    def test_unanswered_fix_checks_stop_the_assembler(self):
        self.s5([survivor("CWE-89", "run", 2)], fixcheck_unanswered=[B])
        self.reply(block(A))
        with self.assertRaisesRegex(ValueError, B):
            self.assemble()
        code, out = self.cli()
        self.assertEqual(code, 2, out)
        self.assertIn(B, out)

    def test_prior_positive_controls_merged(self):
        ctl = {"title": "Parameterised queries", "description": "d", "file_refs": ["lib.py"]}
        old = {"title": "CSRF tokens", "description": "d", "file_refs": ["app.py"], "masked": False}
        self.s4("a1", [], [ctl])
        self.s5([survivor("CWE-89", "run", 2)], positive_controls=[dict(ctl), old])
        self.reply(block(A))
        self.assertEqual(self.assemble()["positive_controls"], [ctl, {k: old[k] for k in ("title", "description", "file_refs")}])
        self.assertEqual(self.assemble(drop_controls=["CSRF tokens"])["positive_controls"], [ctl])

    def test_collisions_and_held_back_noted(self):
        self.agent("a1", "s4", text="", result={"candidates": [cand("CWE-89", "run", 2), cand("CWE-89", "run", 10)],
                                                 "positive_controls": [], "files_examined": 1,
                                                 "held_back": " 2 MEDIUM, 1 LOW held back "})
        self.s4("a2", [])
        prefilter.run(self.work, self.target)
        self.reply(block(A) + block(A + "-2"))
        notes = self.assemble()["coverage"]["truncation_notes"]
        self.assertEqual(notes, ["s5: collision suffix %s-2" % A, "s4: held back: 2 MEDIUM, 1 LOW held back"])

    def test_failed_s4_agents_noted(self):
        self.s5([survivor("CWE-89", "run", 2)], failed=["a3", "a4"])
        self.reply(block(A))
        notes = self.assemble()["coverage"]["truncation_notes"]
        self.assertEqual(len(notes), 1)
        self.assertIn("a3", notes[0])
        self.assertIn("a4", notes[0])


class S7(Base):
    def test_s7_collapse_adds_also_seen_at(self):
        self.s5([survivor("CWE-89", "run", 2), survivor("CWE-89", "entry", 2, file="lib.py")])
        self.reply(block(A) + block(L, cvss=LOW))
        doc = self.assemble(merges=[{"survivor": A, "collapsed": [L]}])
        (f,) = doc["findings"]
        self.assertEqual((f["id"], f["also_seen_at"]), (A, ["lib.py:2"]))
        self.assertEqual(f["cited_file_hashes"], hashes(self.target, "app.py", "lib.py"))
        (r,) = doc["rejected"]
        self.assertEqual(dict(r, reason=None), {"id": L, "title": "t", "file": "lib.py", "line_start": 2,
                                                "reason_code": "DUPLICATE_OF", "reason": None,
                                                "rejected_at_stage": "s6", "duplicate_of": A, "cvss_vector": LOW})
        self.assertEqual(doc["coverage"]["stage_counts"]["deduped"], 1)
        self.assertEqual(errors(doc), [])

    def test_s7_repoints_duplicate_of_and_chain_steps(self):
        dup = {"id": L + "-2", "title": "t", "file": "lib.py", "line_start": 2, "reason_code": "DUPLICATE_OF",
               "reason": "same sink", "rejected_at_stage": "s5", "duplicate_of": L, "cvss_vector": None}
        self.s5([survivor("CWE-89", "run", 2), survivor("CWE-89", "entry", 2, file="lib.py"),
                 survivor("CWE-78", "other", 6), survivor("CWE-22", "third", 10)], rejected=[dup])
        self.reply(block(A) + block(L) + block(B) + block(C))
        # the second merge names L, already collapsed into A, so A collapses into B
        doc = self.assemble(merges=[{"survivor": A, "collapsed": [L]}, {"survivor": B, "collapsed": [L]}],
                            chains=[chain([L, C])])
        self.assertEqual(sorted(byid(doc)), sorted([B, C]))
        self.assertEqual(byid(doc)[B]["also_seen_at"], ["app.py:2", "lib.py:2"])
        self.assertEqual({r["id"]: r["duplicate_of"] for r in doc["rejected"]}, {L + "-2": B, L: B, A: B})
        self.assertEqual([(c["id"], c["steps"]) for c in doc["chains"]], [(chain_id([B, C]), [B, C])])
        self.assertEqual(errors(doc), [])
        with self.assertRaises(ValueError):
            self.assemble(merges=[{"survivor": A, "collapsed": ["0" * 16]}])

    def test_s7_known_confirmed_survives(self):
        old = restored(self.target, "CWE-78", "other", 6)
        self.s5([survivor("CWE-89", "run", 2)], restored=[old])
        self.reply(block(A))
        doc = self.assemble(merges=[{"survivor": A, "collapsed": [B]}])
        self.assertEqual(list(byid(doc)), [B])
        self.assertEqual([(r["id"], r["duplicate_of"]) for r in doc["rejected"]], [(A, B)])
        self.assertEqual(errors(doc), [])

    def test_s7_restored_same_location_no_also_seen_at(self):
        old = restored(self.target, "CWE-200", "run", 2)  # the same sink, filed under another CWE
        self.s5([survivor("CWE-89", "run", 2)], restored=[old])
        self.reply(block(A))
        doc = self.assemble(merges=[{"survivor": old["id"], "collapsed": [A]}])
        self.assertEqual(doc["findings"], [old])
        (note,) = doc["coverage"]["truncation_notes"]
        self.assertIn(A, note)
        self.assertIn(old["id"], note)
        self.assertEqual(errors(doc), [])

    def test_s7_location_already_listed_adds_nothing(self):
        old = restored(self.target, "CWE-89", "run", 2, also_seen_at=["lib.py:2"],
                       cited_file_hashes=hashes(self.target, "app.py", "lib.py"))
        self.s5([survivor("CWE-89", "entry", 2, file="lib.py")], restored=[old])
        self.reply(block(L))
        doc = self.assemble(merges=[{"survivor": A, "collapsed": [L]}])
        self.assertEqual(doc["findings"], [old])
        self.assertEqual(doc["coverage"]["truncation_notes"], [])
        self.assertEqual(skip_set({A}, [old], doc["findings"]), {A})

    def test_s7_restored_new_location_leaves_skip_set(self):
        old = restored(self.target, "CWE-89", "run", 2)
        self.s5([survivor("CWE-89", "entry", 2, file="lib.py")], restored=[old])
        self.reply(block(L))
        doc = self.assemble(merges=[{"survivor": A, "collapsed": [L]}])
        (f,) = doc["findings"]
        self.assertEqual(f["also_seen_at"], ["lib.py:2"])
        self.assertEqual(f["cited_file_hashes"], hashes(self.target, "app.py", "lib.py"))
        self.assertEqual(skip_set({A}, [old], [old]), {A})
        self.assertEqual(skip_set({A}, [old], doc["findings"]), set())
        self.assertEqual(doc["coverage"]["truncation_notes"], [])


class FixCheck(Base):
    def test_fixchecked_enter_findings_and_fixed_ids_reach_run(self):
        still = restored(self.target, "CWE-89", "run", 2, cited_file_hashes=[],
                         fix_check={"verdict": "still-present", "overridden": False, "reason": "reached at app.py:2"})
        unsure = restored(self.target, "CWE-78", "other", 6,
                          fix_check={"verdict": "inconclusive", "overridden": False, "reason": "depends on env"})
        self.s5([survivor("CWE-89", "entry", 2, file="lib.py")], fixchecked=[still, unsure], fixed=[{"id": C, "title": "Path traversal", "reason": "joined under ROOT at app.py:10"}],
                overridden=[], dropped=[A], failed_fixcheck=[])
        self.reply(block(L))
        doc = self.assemble()
        f = byid(doc)
        for fid, verdict in ((A, "still-present"), (B, "inconclusive")):
            self.assertEqual(f[fid]["verification"], {"verdict": "TRUE_POSITIVE", "verified_by": ["fix-check"],
                                                      "corrections": []})
            self.assertEqual((f[fid]["fix_check"]["verdict"], f[fid]["fix_check"]["run"]), (verdict, 2))
            self.assertEqual(f[fid]["status"], "carried")
        self.assertEqual(f[A]["cited_file_hashes"], hashes(self.target, "app.py"))
        self.assertEqual(f[L]["verification"]["verified_by"], ["s6"])
        self.assertNotIn("fix_check", f[L])
        self.assertEqual(doc["run"]["fixed"], [{"id": C, "title": "Path traversal",
                                                "reason": "joined under ROOT at app.py:10"}])
        self.assertEqual(doc["coverage"]["stage_counts"]["verified"], 3)
        self.assertEqual(skip_set({A, B}, [], doc["findings"]), set())  # s10 checks them
        self.assertEqual(errors(doc), [])

    def test_fixcheck_survivors(self):
        gap = survivor("CWE-89", "run", 2, fix_check={"verdict": "gap", "overridden": False, "reason": "via /v2"})
        over = survivor("CWE-78", "other", 6, status="carried", first_seen_run=1,
                        fix_check={"verdict": "fixed", "overridden": False, "reason": "guarded"})
        self.s5([gap, over], fixchecked=[], fixed=[], overridden=[B], dropped=[A], failed_fixcheck=[])
        self.reply(block(A) + block(B))
        f = byid(self.assemble())
        self.assertEqual(f[A]["fix_check"], {"verdict": "gap", "overridden": False, "reason": "via /v2", "run": 2})
        self.assertEqual(f[B]["fix_check"], {"verdict": "fixed", "overridden": True, "reason": "guarded", "run": 2})
        self.assertEqual([f[i]["verification"]["verified_by"] for i in (A, B)], [["fix-check", "s6"]] * 2)
        self.reply(block(A, "FALSE_POSITIVE") + block(B, conf=5))
        doc = self.assemble()
        self.assertEqual((doc["findings"], doc["run"]["fixed"]),
                         ([], sorted([{"id": A, "title": "t", "reason": "via /v2"},
                                      {"id": B, "title": "t", "reason": "guarded"}], key=lambda x: x["id"])))
        self.assertEqual(errors(doc), [])
        self.reply("")  # s6 never decided: nothing is claimed fixed
        self.assertEqual(self.assemble(s6_failed=[A, B])["run"]["fixed"], [])

    def test_carried_inconclusive_and_moved_gap(self):
        kept = restored(self.target, "CWE-89", "run", 2,
                        fix_check={"verdict": "inconclusive", "overridden": False, "reason": "depends on env"})
        old = restored(self.target, "CWE-79", "third", 10, fix_check={"verdict": "gap", "overridden": False,
                                                                     "reason": "r", "run": 1})
        moved = survivor("CWE-78", "other", 6, moved_from=C,
                         fix_check={"verdict": "gap", "overridden": False, "reason": "via helper"})
        self.s5([moved], restored=[kept, old], fixchecked=[], fixed=[], overridden=[], dropped=[],
                moved={B: C}, failed_fixcheck=[])
        self.reply(block(B))
        doc = self.assemble()
        f = byid(doc)
        self.assertEqual((f[A]["fix_check"]["run"], f[old["id"]]["fix_check"]["run"], f[B]["moved_from"]), (2, 1, C))
        self.assertEqual((doc["run"]["fixed"], errors(doc)), ([], []))
        self.reply(block(B, "FALSE_POSITIVE"))
        self.assertEqual(self.assemble()["run"]["fixed"], [{"id": C, "title": "t", "reason": "via helper"}])

    def test_failed_fixcheck_noted(self):
        self.s5([survivor("CWE-89", "run", 2)], fixchecked=[], fixed=[], overridden=[], dropped=[],
                failed_fixcheck=["f1"])
        self.reply(block(A))
        (note,) = self.assemble()["coverage"]["truncation_notes"]
        self.assertIn("fix-check", note)
        self.assertIn("f1", note)


if __name__ == "__main__":
    unittest.main()
