#!/usr/bin/env python3
"""Test suite for assets/check_snippets_match_source.py."""
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
ASSETS = os.path.join(ROOT, "skills", "security-scan", "assets")
sys.path.insert(0, ASSETS)

import check_snippets_match_source as mod  # noqa: E402

CLI = os.path.join(ASSETS, "check_snippets_match_source.py")
FIXTURE = os.path.join(HERE, "fixtures", "vulnerable-app")
RUNS = [
    os.path.join(FIXTURE, "security-scan", "vulnerable-app_2026-08-27_run-%d_findings.json" % n)
    for n in (1, 2)
]
NUMBERED = re.compile(r" *(\d+)\| ")
BS = chr(92)  # backslash, spelled out so the UNC path below is unambiguous
UNC = BS * 2 + "localhost" + BS + "share" + BS + "x.txt"  # this PC only


def _write(root, name, data):
    # binary, so Windows does not translate line endings
    with open(os.path.join(root, name), "wb") as fh:
        fh.write(data)


def _lines(count):
    return "".join("line %d\n" % n for n in range(1, count + 1)).encode("utf-8")


def _finding(**fields):
    base = {"id": "f1", "file": "app.py", "line_start": 5, "line_end": 5,
            "code_snippet": "line 5", "source_ref": "app.py:5", "sink_ref": "app.py:5"}
    base.update(fields)
    return base


def _doc(root, findings):
    path = os.path.join(root, "findings.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"findings": findings}, fh)
    return path


def _run(args, env=None):
    return subprocess.run([sys.executable, CLI] + args, capture_output=True,
                          encoding="utf-8", env=env)


def _numbers(text):
    return [int(m.group(1)) for m in map(NUMBERED.match, text.splitlines()) if m]


class TestCheckSnippets(unittest.TestCase):
    def test_existing_checks_still_pass_on_fixture(self):
        for findings in RUNS:
            with self.subTest(findings=os.path.basename(findings)):
                proc = _run([findings, FIXTURE])
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertTrue(proc.stdout.startswith("OK:"), proc.stdout)

    def test_windows_contains_cited_line(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "app.py", _lines(10))
            out = mod.windows_for_finding({"source_ref": "app.py:5"}, d)
        self.assertEqual(out.splitlines()[0], "### app.py:5")
        self.assertIn("    5| line 5", out.splitlines())

    def test_window_clamps_at_file_bounds(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "app.py", _lines(10))
            out = mod.windows_for_finding({"source_ref": "app.py:1", "sink_ref": "app.py:10"}, d, radius=3)
        first, last = out.split("\n\n")
        self.assertEqual(first, "### app.py:1\n    1| line 1\n    2| line 2\n    3| line 3\n    4| line 4")
        self.assertEqual(last, "### app.py:10\n    7| line 7\n    8| line 8\n    9| line 9\n   10| line 10")

    def test_windows_dedupes_identical_refs(self):
        same = {"file": "app.py", "line_start": 5, "source_ref": "app.py:5", "sink_ref": "app.py:5"}
        distinct = {"file": "app.py", "line_start": 2, "source_ref": "app.py:5", "sink_ref": "app.py:8"}
        with tempfile.TemporaryDirectory() as d:
            _write(d, "app.py", _lines(10))
            headings = [[l for l in mod.windows_for_finding(f, d).splitlines() if l.startswith("### ")]
                        for f in (same, distinct)]
        self.assertEqual(headings, [["### app.py:5"], ["### app.py:5", "### app.py:8", "### app.py:2"]])

    def test_windows_flag_does_not_change_exit_code(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "app.py", _lines(10))
            fabricated = _doc(d, [_finding(code_snippet="this line is not in the file")])
            plain = _run([fabricated, d])
            self.assertEqual(plain.returncode, 1, plain.stdout)
            for extra in (["--windows"], ["--windows", "2"]):
                with self.subTest(extra=extra):
                    proc = _run([fabricated, d] + extra)
                    self.assertEqual(proc.returncode, 1, proc.stderr)
                    self.assertEqual(proc.stderr, "")
                    self.assertTrue(proc.stdout.startswith(plain.stdout), proc.stdout)
        clean = _run([RUNS[0], FIXTURE, "--windows"])
        self.assertEqual(clean.returncode, 0, clean.stderr)


class TestWindowsRobustness(unittest.TestCase):
    """Behaviour --windows adds beyond the pinned five: it prints file contents named by findings.json."""

    def test_refs_that_cannot_be_read_are_skipped(self):
        with tempfile.TemporaryDirectory() as d:
            repo = os.path.join(d, "repo")
            os.mkdir(repo)
            _write(repo, "app.py", _lines(10))
            _write(repo, "legacy.c", b"int a;\n/* caf" + bytes([0xE9]) + b" */\n")  # not UTF-8
            _write(d, "secret.txt", b"TOP-SECRET\n")  # exists, so only the containment check can reject it
            refs = ["missing.py:3", "app.py:99", "app.py:0", "app.py:x", "app.py", None, 7,
                    "legacy.c:2", "app" + chr(0) + ".py:3",
                    "../secret.txt:1", os.path.join(d, "secret.txt") + ":1"]
            if os.name == "nt":
                refs.append(UNC + ":1")
            cases = [{"source_ref": r} for r in refs]
            cases += [{"file": "../secret.txt", "line_start": 1}, {"file": "app.py", "line_start": 99},
                      {}, {"file": "app.py"}, {"line_start": 5}]
            for case in cases:
                with self.subTest(case=case):
                    self.assertEqual(mod.windows_for_finding(case, repo), "")
            # a bad ref costs only its own block
            out = mod.windows_for_finding({"source_ref": "../secret.txt:1", "sink_ref": "app.py:5"}, repo)
            self.assertEqual(out.splitlines()[0], "### app.py:5")
            self.assertNotIn("TOP-SECRET", out)

    def test_cli_windows_prints_id_header_and_blocks_in_utf8(self):
        text = "# %s %s %s" % (chr(0x142), chr(0x2192), chr(0x4E2D))  # l-stroke, arrow, CJK: none fit in cp1252
        with tempfile.TemporaryDirectory() as d:
            _write(d, "u.py", ("x = 1\n" + text + "\n").encode("utf-8"))
            doc = _doc(d, [_finding(file="u.py", line_start=2, line_end=2, code_snippet=text,
                                    source_ref="u.py:2", sink_ref="u.py:2")])
            narrow = dict(os.environ, PYTHONIOENCODING="cp1252")  # a narrow stdout, as on a Windows pipe
            proc = _run([doc, d, "--windows"], env=narrow)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.splitlines()[1:],
                         ["", "## f1", "### u.py:2", "    1| x = 1", "    2| " + text])

    def test_cli_radius_argument_default_explicit_and_invalid(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "app.py", _lines(100))
            doc = _doc(d, [_finding(line_start=50, line_end=50, code_snippet="line 50",
                                    source_ref="app.py:50", sink_ref="app.py:50")])

            def shown(extra):
                proc = _run([doc, d] + extra)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                return _numbers(proc.stdout)

            self.assertEqual(shown(["--windows"]), list(range(20, 81)))
            self.assertEqual(shown(["--windows", "2"]), [48, 49, 50, 51, 52])
            self.assertEqual(shown(["--windows", "0"]), [50])
            self.assertEqual(_numbers(mod.windows_for_finding({"source_ref": "app.py:50"}, d)),
                             list(range(20, 81)))
            for bad in (["--windows", "abc"], ["--windows", "-1"], ["--windows", "2", "3"], ["--bogus"]):
                with self.subTest(args=bad):
                    proc = _run([doc, d] + bad)
                    self.assertEqual(proc.returncode, 2, proc.stdout)
                    self.assertIn("usage:", proc.stderr)


if __name__ == "__main__":
    unittest.main()
