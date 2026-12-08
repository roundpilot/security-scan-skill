#!/usr/bin/env python3
"""Test suite for assets/ledger.py."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ASSETS = os.path.join(os.path.dirname(HERE), "skills", "security-scan", "assets")
sys.path.insert(0, ASSETS)

import ledger as mod  # noqa: E402
import scan_prep  # noqa: E402

CLI = os.path.join(ASSETS, "ledger.py")
IDENT = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"]
H1, H2, H3 = "1" * 64, "2" * 64, "3" * 64


def _write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def _dump(path, obj):
    _write(path, json.dumps(obj))


def _git(root, *args):
    subprocess.run(["git", "-C", root] + list(args), check=True, capture_output=True)


def _transcript(path, reads):
    """Write a subagent JSONL; reads are (file_path, first_line, count, structured).

    structured: True gives only toolUseResult.file, False only N<TAB> prefixes, and a (startLine, numLines)
    pair gives the prefixes for first_line..count plus a toolUseResult.file claiming that span.
    """
    rows = []
    for i, (fp, start, n, structured) in enumerate(reads):
        tid = "toolu_%d" % i
        rows.append({"type": "assistant", "message": {"role": "assistant", "content": [
            {"type": "tool_use", "id": tid, "name": "Read", "input": {"file_path": fp, "offset": start, "limit": n}}]}})
        body = "".join("%6d\tx\n" % k for k in range(start, start + n))
        result = {"type": "tool_result", "tool_use_id": tid,
                  "content": "x" if structured is True else [{"type": "text", "text": body}]}
        row = {"type": "user", "message": {"role": "user", "content": [result]}}
        if structured:
            s, m = (start, n) if structured is True else structured
            row["toolUseResult"] = {"type": "text", "file": {
                "filePath": fp, "content": "x", "numLines": m, "startLine": s, "totalLines": s + m - 1}}
        rows.append(row)
    _write(path, "".join(json.dumps(r) + "\n" for r in rows))


class LedgerTests(unittest.TestCase):
    def setUp(self):
        self.mem = self._dir()
        plugin = self._dir()
        self.skill = os.path.join(plugin, "skills", "security-scan")
        _write(os.path.join(self.skill, "references", "lenses", "crypto.md"), "crypto lens\n")
        _write(os.path.join(self.skill, "references", "lenses", "iac.md"), "iac lens\n")
        self.brief = os.path.join(plugin, "agents", "s4.md")
        _write(self.brief, "s4 brief\n")

    def _dir(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        return tmp.name

    def _work(self, files, agents=(), target="C:/repo", boundary=None):
        """files are (path, class, lines, sha256); agents are (description, reads[, status])."""
        wd = self._dir()
        _dump(os.path.join(wd, "scan-prep.json"), {
            "target_path": target, "git": False, "commit": None, "dirty": True,
            "files": [{"path": p, "class": c, "lines": n, "sha256": h} for p, c, n, h in files]})
        if boundary is not None:
            _dump(os.path.join(wd, "boundary-files.json"), boundary)
        for k, agent in enumerate(agents):
            tp = os.path.join(wd, "t", "subagents", "agent-a%d.jsonl" % k)
            _transcript(tp, agent[1])
            _dump(os.path.join(wd, "agents", "a%d.json" % k), {
                "type": "security-scan:s4", "description": agent[0], "status": agent[2] if len(agent) > 2 else "ok",
                "transcript_path": tp, "result": None, "text": "", "injection": [], "masked": False})
        return wd

    def _update(self, wd, run=1, mem=None):
        mod.update(mem or self.mem, wd, run, self.skill)
        return mod.load_ledger(mem or self.mem)

    def _diff(self, wd):
        with open(os.path.join(wd, "scan-prep.json"), encoding="utf-8") as fh:
            prep = json.load(fh)
        led = mod.load_ledger(self.mem)
        return mod.diff(led, prep, mod.load_boundary(wd, led), mod.lens_hashes(self.skill), prep["target_path"])

    def _cli(self, *args):
        return subprocess.run([sys.executable, "-I", CLI] + list(args), capture_output=True, text=True)

    def test_windows_paths_match(self):
        wd = self._work([("app/x.py", "code", 3, H1)], [("chunk: app", [("C:\\Repo\\App\\X.py", 1, 3, False)])])
        tp = os.path.join(wd, "t", "subagents", "agent-a0.jsonl")
        self.assertEqual(mod.read_ranges(tp), {"c:/Repo/App/X.py": {1, 2, 3}})
        self.assertEqual(self._update(wd)["files"]["app/x.py"]["deep_dived"], {"run": 1, "sha256": H1})

    def test_long_file_needs_all_ranges(self):
        p, big = "C:\\repo\\big.py", [("big.py", "code", 2238, H1)]
        full = self._work(big, [("chunk: big", [(p, 1, 2000, True), (p, 2001, 238, False)])])
        self.assertEqual(self._update(full)["files"]["big.py"]["deep_dived"], {"run": 1, "sha256": H1})
        part = self._work(big, [("chunk: big", [(p, 1, 2000, True)])])
        self.assertIsNone(self._update(part, mem=self._dir())["files"]["big.py"]["deep_dived"])
        split = self._work(big, [("chunk: a", [(p, 1, 2000, True)]), ("chunk: b", [(p, 2001, 238, True)])])
        self.assertIsNone(self._update(split, mem=self._dir())["files"]["big.py"]["deep_dived"])

    def test_lens_reads_not_deep_dive(self):
        wd = self._work([("a.py", "code", 5, H1)], [("lens: crypto", [("C:/repo/a.py", 1, 5, True)])])
        entry = self._update(wd)["files"]["a.py"]
        self.assertIsNone(entry["deep_dived"])
        self.assertEqual(entry["lenses"], {"crypto": H1})

    def test_hash_change_unsets_coverage(self):
        reads = [("C:/repo/a.py", 1, 5, True)]
        self._update(self._work([("a.py", "code", 5, H1)], [("chunk: a", reads), ("lens: crypto", reads)]))
        wd = self._work([("a.py", "code", 5, H2)])
        ch = self._diff(wd)
        self.assertEqual(ch["changed"], ["a.py"])
        self.assertEqual(ch["uncovered"], ["a.py"])
        self.assertEqual(ch["coverage"], {"deep_dived": 0, "attack_surface": 1})
        entry = self._update(wd, 2)["files"]["a.py"]
        self.assertEqual((entry["sha256"], entry["deep_dived"], entry["lenses"]), (H2, None, {}))

    def test_rename_by_hash_outside_git(self):
        self._update(self._work([("old/a.py", "code", 5, H1)], [("chunk: a", [("C:/repo/old/a.py", 1, 5, True)])]))
        wd = self._work([("new/a.py", "code", 5, H1)])
        ch = self._diff(wd)
        self.assertEqual(ch["renamed"], [["old/a.py", "new/a.py"]])
        self.assertEqual((ch["added"], ch["deleted"], ch["changed"], ch["uncovered"]), ([], [], [], []))
        files = self._update(wd, 2)["files"]
        self.assertEqual(list(files), ["new/a.py"])
        self.assertEqual(files["new/a.py"]["deep_dived"], {"run": 1, "sha256": H1})

    def test_git_rename_followed(self):
        repo = self._dir()
        _write(os.path.join(repo, "sub", "a.py"), "".join("line %d\n" % i for i in range(30)))
        _git(repo, "init", "-q")
        _git(repo, "add", "-A")
        _git(repo, *IDENT, "commit", "-q", "-m", "x")
        target = os.path.join(repo, "sub")
        before = scan_prep.build(target)
        sha = before["files"][0]["sha256"]
        led = {"commit": before["commit"], "boundary": [], "lens_hashes": {}, "brief_hashes": {}, "files": {
            "a.py": {"sha256": sha, "class": "code", "deep_dived": {"run": 1, "sha256": sha}, "lenses": {}}}}
        _git(repo, "mv", "sub/a.py", "sub/b.py")
        with open(os.path.join(target, "b.py"), "a", encoding="utf-8", newline="\n") as fh:
            fh.write("line 30\n")
        _git(repo, *IDENT, "commit", "-qam", "y")
        prep = scan_prep.build(target)
        ch = mod.diff(led, prep, [], {}, prep["target_path"])
        self.assertEqual(ch["renamed"], [["a.py", "b.py"]])
        self.assertEqual((ch["changed"], ch["added"], ch["deleted"], ch["uncovered"]), (["b.py"], [], [], ["b.py"]))
        led["commit"] = "f" * 40
        ch = mod.diff(led, prep, [], {}, prep["target_path"])
        self.assertEqual((ch["renamed"], ch["added"], ch["deleted"]), ([], ["b.py"], ["a.py"]))

    def test_deleted_boundary_file_sets_flag(self):
        files = [("auth.py", "code", 5, H1), ("x.py", "code", 5, H2), ("y.py", "code", 5, H3)]
        self._update(self._work(files, boundary=["auth.py"]))
        self.assertTrue(self._diff(self._work(files[1:], boundary=[]))["boundary_changed"])
        self.assertFalse(self._diff(self._work(files[:2], boundary=["auth.py"]))["boundary_changed"])

    def test_modified_boundary_file_dropped_from_list_sets_flag(self):
        self._update(self._work([("auth.py", "code", 5, H1), ("x.py", "code", 5, H2)], boundary=["auth.py"]))
        ch = self._diff(self._work([("auth.py", "code", 5, H3), ("x.py", "code", 5, H2)], boundary=[]))
        self.assertEqual((ch["changed"], ch["boundary_changed"]), (["auth.py"], True))

    def test_added_file_is_changed(self):
        self._update(self._work([("a.py", "code", 5, H1)]))
        ch = self._diff(self._work([("a.py", "code", 5, H1), ("mw.py", "code", 5, H2)], boundary=["mw.py"]))
        self.assertEqual((ch["added"], ch["changed"], ch["uncovered"]), (["mw.py"], ["mw.py"], ["a.py", "mw.py"]))
        self.assertTrue(ch["boundary_changed"])

    def test_lens_hash_change_listed(self):
        wd = self._work([("a.py", "code", 5, H1)])
        r = self._cli("update", self.mem, wd, "--run", "1", "--skill-root", self.skill)
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        _write(os.path.join(self.skill, "references", "lenses", "crypto.md"), "crypto lens v2\n")
        r = self._cli("diff", self.mem, wd, "--skill-root", self.skill)
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        with open(os.path.join(wd, "changes.json"), encoding="utf-8") as fh:
            ch = json.load(fh)
        self.assertEqual((ch["lenses_changed"], ch["changed"]), (["crypto"], []))

    def test_brief_change_does_not_unset_coverage(self):
        files = [("a.py", "code", 5, H1)]
        before = self._update(self._work(files, [("chunk: a", [("C:/repo/a.py", 1, 5, True)])]))["brief_hashes"]
        _write(self.brief, "s4 brief v2\n")
        wd = self._work(files)
        ch = self._diff(wd)
        self.assertEqual((ch["uncovered"], ch["lenses_changed"]), ([], []))
        self.assertEqual(ch["coverage"], {"deep_dived": 1, "attack_surface": 1})
        led = self._update(wd, 2)
        self.assertEqual(led["files"]["a.py"]["deep_dived"], {"run": 1, "sha256": H1})
        self.assertNotEqual(led["brief_hashes"]["s4"], before["s4"])

    def test_reset_clears(self):
        self._update(self._work([("a.py", "code", 5, H1)]))
        self.assertTrue(os.path.isfile(os.path.join(self.mem, "ledger.json")))
        self.assertEqual(self._cli("reset", self.mem).returncode, 0)
        self.assertIsNone(mod.load_ledger(self.mem))
        self.assertEqual(self._cli("reset", self.mem).returncode, 0)

    def test_tests_and_docs_not_in_denominator(self):
        files = [("a.py", "code", 5, H1), ("tests/test_a.py", "test", 5, H1), ("README.md", "doc", 5, H1),
                 ("s.css", "stylesheet", 5, H1), ("c.yml", "config", 5, H1), ("i.png", "binary", 0, H1),
                 ("pkg/__init__.py", "code", 0, H1)]
        ch = self._diff(self._work(files))
        self.assertEqual(ch["coverage"], {"deep_dived": 0, "attack_surface": 2})
        self.assertEqual(ch["uncovered"], ["a.py", "c.yml"])

    def test_update_writes_totals(self):
        files = [("a.py", "code", 5, H1), ("b.py", "code", 5, H2), ("README.md", "doc", 5, H3),
                 ("pkg/__init__.py", "code", 0, H3)]
        wd = self._work(files, [("chunk: a", [("C:/repo/a.py", 1, 5, True), ("C:/repo/README.md", 1, 5, True)]),
                                ("lens: crypto", [("C:/repo/a.py", 1, 2, True), ("C:/elsewhere/x.py", 1, 5, True)])])
        self._update(wd)
        with open(os.path.join(wd, "ledger-totals.json"), encoding="utf-8") as fh:
            # files_examined counts each in-scope path any s4 agent read once
            self.assertEqual(json.load(fh), {"deep_dived_total": 1, "attack_surface_total": 2, "files_examined": 2})

    def test_failed_agent_reads_not_counted(self):
        wd = self._work([("a.py", "code", 5, H1)], [("chunk: a", [("C:/repo/a.py", 1, 5, True)], "unparsed")])
        self.assertIsNone(self._update(wd)["files"]["a.py"]["deep_dived"])

    def test_description_from_meta(self):
        wd = self._work([("a.py", "code", 5, H1)], [("", [("C:/repo/a.py", 1, 5, True)])])
        _dump(os.path.join(wd, "t", "subagents", "agent-a0.meta.json"),
              {"agentType": "security-scan:s4", "description": "chunk: a"})
        self.assertEqual(self._update(wd)["files"]["a.py"]["deep_dived"], {"run": 1, "sha256": H1})

    def test_case_only_twins_credit_neither(self):
        wd = self._work([("App/X.py", "code", 3, H1), ("app/x.py", "code", 3, H2)],
                        [("chunk: app", [("C:\\repo\\app\\x.py", 1, 3, True)])])
        files = self._update(wd)["files"]
        self.assertEqual((files["App/X.py"]["deep_dived"], files["app/x.py"]["deep_dived"]), (None, None))

    def test_structured_and_prefixes_intersect(self):
        tp = os.path.join(self._dir(), "agent-x.jsonl")
        _transcript(tp, [("C:/repo/a.py", 3, 5, (1, 5)), ("C:/repo/b.py", 1, 3, True)])
        self.assertEqual(mod.read_ranges(tp), {"c:/repo/a.py": {3, 4, 5}, "c:/repo/b.py": {1, 2, 3}})

    def test_changed_lens_drops_stale_entries(self):
        files = [("a.py", "code", 5, H1), ("b.py", "code", 5, H2)]
        both = [("C:/repo/a.py", 1, 5, True), ("C:/repo/b.py", 1, 5, True)]
        self._update(self._work(files, [("lens: crypto", both), ("lens: iac", both[1:])]))
        _write(os.path.join(self.skill, "references", "lenses", "crypto.md"), "crypto lens v2\n")
        wd = self._work(files, [("lens: crypto", both[:1])])
        self.assertEqual(self._diff(wd)["lenses_changed"], ["crypto"])
        led = self._update(wd, 2)
        self.assertEqual((led["files"]["a.py"]["lenses"], led["files"]["b.py"]["lenses"]), ({"crypto": H1}, {"iac": H2}))
        self.assertEqual(self._diff(wd)["lenses_changed"], [])
        os.remove(os.path.join(self.skill, "references", "lenses", "iac.md"))
        self.assertEqual(self._update(self._work(files), 3)["files"]["b.py"]["lenses"], {})

    def test_carry_rebuilds_deep_dived(self):
        _dump(os.path.join(self.mem, "ledger.json"), {
            "commit": None, "boundary": [], "lens_hashes": mod.lens_hashes(self.skill), "brief_hashes": {}, "files": {
                "a.py": {"sha256": H1, "class": "code", "deep_dived": {"run": 1, "sha256": H1, "note": "x"}},
                "b.py": {"sha256": H2, "class": "code", "deep_dived": {"run": "1", "sha256": H2}}}})
        files = self._update(self._work([("a.py", "code", 5, H1), ("b.py", "code", 5, H2)]), 2)["files"]
        self.assertEqual((files["a.py"]["deep_dived"], files["b.py"]["deep_dived"]), ({"run": 1, "sha256": H1}, None))

    def test_malformed_prep_exits_2(self):
        wd = self._work([("a.py", "code", 5, H1)])
        missing = {"path": "a.py", "class": "code", "sha256": H1}
        for bad in (missing, dict(missing, lines="5")):
            _dump(os.path.join(wd, "scan-prep.json"), {"target_path": "C:/repo", "files": [bad]})
            for args in (("diff", self.mem, wd), ("update", self.mem, wd, "--run", "1")):
                r = self._cli(*args, "--skill-root", self.skill)
                self.assertEqual(r.returncode, 2)
                self.assertIn("scan-prep.json", r.stderr)
                self.assertNotIn("Traceback", r.stderr)

    def test_update_warns_on_unreadable_ledger(self):
        _write(os.path.join(self.mem, "ledger.json"), "{not json")
        r = self._cli("update", self.mem, self._work([("a.py", "code", 5, H1)]), "--run", "1", "--skill-root", self.skill)
        self.assertEqual(r.returncode, 0)
        self.assertIn("unreadable ledger.json", r.stderr)
        self.assertIsNotNone(mod.load_ledger(self.mem))


if __name__ == "__main__":
    unittest.main()
