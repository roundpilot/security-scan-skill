#!/usr/bin/env python3
"""Test suite for assets/check_snippets_match_source.py."""
import contextlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
ASSETS = os.path.join(ROOT, "skills", "security-scan", "assets")
sys.path.insert(0, ASSETS)

import check_snippets_match_source as mod  # noqa: E402

CLI = os.path.join(ASSETS, "check_snippets_match_source.py")
FIXTURE = os.path.join(HERE, "fixtures", "vulnerable-app")
RUNS = [
    os.path.join(FIXTURE, "security-scan", "vulnerable-app_%s_run-%d_findings.json" % run)
    for run in (("2026-11-04", 1), ("2026-11-04", 2), ("2026-11-30", 3))
]
NUMBERED = re.compile(r" *(\d+)\| ")
BS = chr(92)  # backslash, spelled out so the UNC path below is unambiguous
UNC = BS * 2 + "localhost" + BS + "share" + BS + "x.txt"  # this PC only
CRLF = bytes([13, 10])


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


def _headings(text):
    return [l for l in text.splitlines() if l.startswith("### ")]


def _main_quiet(argv):
    """Run main() in this process; return (exit code, stdout text)."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = mod.main(["check_snippets_match_source.py"] + argv)
    return code, out.getvalue()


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
        self.assertEqual(out.splitlines()[0], "### app.py:1-10")
        self.assertIn("    5| line 5", out.splitlines())

    def test_window_clamps_at_file_bounds(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "app.py", _lines(10))
            out = mod.windows_for_finding({"source_ref": "app.py:1", "sink_ref": "app.py:10"}, d, radius=3)
        first, last = out.split("\n\n")
        self.assertEqual(first, "### app.py:1-4\n    1| line 1\n    2| line 2\n    3| line 3\n    4| line 4")
        self.assertEqual(last, "### app.py:7-10\n    7| line 7\n    8| line 8\n    9| line 9\n   10| line 10")

    def test_windows_dedupes_identical_refs(self):
        same = {"file": "app.py", "line_start": 5, "source_ref": "app.py:5", "sink_ref": "app.py:5"}
        # far apart at radius 2, so nothing merges and each of the three sources must add its own block
        apart = {"file": "app.py", "line_start": 50, "source_ref": "app.py:10", "sink_ref": "app.py:30"}
        # the same line number in two files is two refs, not one
        cross = {"source_ref": "a.py:5", "sink_ref": "b.py:5"}
        with tempfile.TemporaryDirectory() as d:
            _write(d, "app.py", _lines(100))
            _write(d, "a.py", _lines(10))
            _write(d, "b.py", _lines(10))
            found = [_headings(mod.windows_for_finding(f, d, radius=2)) for f in (same, apart, cross)]
        self.assertEqual(found, [["### app.py:3-7"],
                                 ["### app.py:8-12", "### app.py:28-32", "### app.py:48-52"],
                                 ["### a.py:3-7", "### b.py:3-7"]])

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


class TestMergedWindows(unittest.TestCase):
    """Windows in one file that overlap or touch print once, as a single range."""

    def test_overlapping_refs_merge_into_one_window(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "app.py", _lines(60))
            out = mod.windows_for_finding({"source_ref": "app.py:27", "sink_ref": "app.py:31"}, d)
        self.assertEqual(_headings(out), ["### app.py:1-60"])
        self.assertNotIn("\n\n", out)
        self.assertEqual(_numbers(out), list(range(1, 61)))  # every line once, none repeated

    def test_distant_refs_stay_separate(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "app.py", _lines(200))
            # the later line is cited first, so the blocks must still come out in file order
            out = mod.windows_for_finding({"source_ref": "app.py:150", "sink_ref": "app.py:5"}, d)
        self.assertEqual(_headings(out), ["### app.py:1-35", "### app.py:120-180"])
        self.assertEqual(len(out.split("\n\n")), 2)
        self.assertEqual(_numbers(out), list(range(1, 36)) + list(range(120, 181)))

    def test_touching_windows_merge_but_a_gap_keeps_them_apart(self):
        def headings(first, second):
            finding = {"source_ref": "app.py:%d" % first, "sink_ref": "app.py:%d" % second}
            return _headings(mod.windows_for_finding(finding, d, radius=2))

        with tempfile.TemporaryDirectory() as d:
            _write(d, "app.py", _lines(40))
            touching = headings(10, 15)  # 8-12 then 13-17: no line between them
            gapped = headings(10, 16)  # 8-12 then 14-18: line 13 sits between them
        self.assertEqual(touching, ["### app.py:8-17"])
        self.assertEqual(gapped, ["### app.py:8-12", "### app.py:14-18"])

    def test_line_end_is_windowed(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "app.py", _lines(200))
            span = mod.windows_for_finding({"file": "app.py", "line_start": 10, "line_end": 80}, d)
            inverted = mod.windows_for_finding({"file": "app.py", "line_start": 80, "line_end": 10}, d)
            end_only = mod.windows_for_finding({"file": "app.py", "line_end": 80}, d)
        # lines 41-49 are cited too but fall between the two ends own windows, so the span is one block
        self.assertEqual(_headings(span), ["### app.py:1-110"])
        self.assertEqual(_numbers(span), list(range(1, 111)))
        self.assertEqual(inverted, span)
        self.assertEqual(_headings(end_only), ["### app.py:50-110"])

    def test_span_running_past_the_end_is_clipped(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "app.py", _lines(10))
            out = mod.windows_for_finding({"file": "app.py", "line_start": 5, "line_end": 99}, d)
        self.assertEqual(_headings(out), ["### app.py:1-10"])

    def test_backslash_and_slash_spellings_share_one_block(self):
        slash, back = "sub/dir/deep.py", "sub" + BS + "dir" + BS + "deep.py"
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "sub", "dir"))
            _write(d, slash, _lines(100))
            found = [mod.windows_for_finding({"source_ref": slash + ":10", "sink_ref": back + ":12"}, d),
                     mod.windows_for_finding({"source_ref": back + ":10", "sink_ref": slash + ":12"}, d)]
        for out in found:
            self.assertEqual(_headings(out), ["### sub/dir/deep.py:1-42"])


class TestWindowsRobustness(unittest.TestCase):
    """Behaviour added beyond the brief: --windows prints file contents named by findings.json, and sources need not be UTF-8."""

    def test_refs_that_cannot_be_read_are_skipped(self):
        with tempfile.TemporaryDirectory() as d:
            repo = os.path.join(d, "repo")
            os.mkdir(repo)
            _write(repo, "app.py", _lines(10))
            _write(d, "secret.txt", b"TOP-SECRET\n")  # exists, so only the containment check can reject it
            refs = ["missing.py:3", "app.py:99", "app.py:0", "app.py:x", "app.py", None, 7,
                    "app" + chr(0) + ".py:3",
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
            self.assertEqual(out.splitlines()[0], "### app.py:1-10")
            self.assertNotIn("TOP-SECRET", out)

    def test_non_utf8_source_does_not_traceback(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "legacy.c", b"int a;\n/* caf" + bytes([0xE9]) + b" */\nint b;\n")  # Latin-1, not UTF-8
            doc = _doc(d, [_finding(file="legacy.c", line_start=3, line_end=3, code_snippet="int b;",
                                    source_ref="legacy.c:2", sink_ref="legacy.c:3")])
            plain = _run([doc, d])
            windows = _run([doc, d, "--windows"])
        for proc in (plain, windows):
            self.assertNotIn("Traceback", proc.stdout + proc.stderr)
            self.assertIn(proc.returncode, (0, 1))
            self.assertTrue(proc.stdout.startswith("OK:"), proc.stdout)  # the cited lines are intact: a clean pass
        self.assertIn("    3| int b;", windows.stdout.splitlines())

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
                         ["", "## f1", "### u.py:1-2", "    1| x = 1", "    2| " + text])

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


    def test_plain_form_non_ascii_path_no_traceback(self):
        name = "%s%s.py" % (chr(0x142), chr(0x4E2D))  # l-stroke and CJK: neither fits in cp1252
        with tempfile.TemporaryDirectory() as d:
            doc = _doc(d, [_finding(id=chr(0x142) + "1", file=name, source_ref=name + ":1")])
            narrow = dict(os.environ, PYTHONIOENCODING="cp1252")  # a narrow stdout, as on a Windows pipe
            proc = _run([doc, d], env=narrow)
        self.assertNotIn("Traceback", proc.stderr)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn(chr(0x142) + "1: file: '" + name + "' does not exist", proc.stdout)

    def test_deeply_nested_findings_exit_2_without_traceback(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "findings.json")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("[" * 200000)
            proc = _run([path, d])
        self.assertEqual(proc.returncode, 2, proc.stdout)
        self.assertNotIn("Traceback", proc.stderr)



class TestCheckPhaseConfinement(unittest.TestCase):
    """The check phase, like the window phase, only touches files under the target root."""

    def test_out_of_root_ref_is_a_violation(self):
        with tempfile.TemporaryDirectory() as d:
            repo = os.path.join(d, "repo")
            os.mkdir(repo)
            _write(repo, "app.py", _lines(10))
            _write(d, "secret.txt", _lines(10))  # a snippet from it would match, if it were read
            secret = os.path.join(d, "secret.txt")
            doc = _doc(d, [_finding(id="f1", source_ref="../secret.txt:1"),
                           _finding(id="f2", sink_ref=secret + ":1"),
                           _finding(id="f3", file="../secret.txt")])
            touched = []
            real_open, real_isfile = open, os.path.isfile

            def spy_open(path, *args, **kwargs):
                touched.append(os.fspath(path))
                return real_open(path, *args, **kwargs)

            def spy_isfile(path):
                touched.append(os.fspath(path))
                return real_isfile(path)

            with mock.patch("builtins.open", spy_open):
                with mock.patch("os.path.isfile", spy_isfile):
                    code, out = _main_quiet([doc, repo])
            plain = _run([doc, repo])
        self.assertEqual(code, 1, out)
        self.assertEqual(plain.returncode, 1, plain.stdout)
        self.assertIn("f1: source_ref: cited file '../secret.txt' does not exist under target root", out)
        self.assertIn("f2: sink_ref: cited file", out)
        self.assertIn("f3: file: '../secret.txt' does not exist under target root", out)
        self.assertIn("3 violation(s)", out)
        seen = {os.path.normcase(os.path.realpath(p)) for p in touched}
        self.assertNotIn(os.path.normcase(os.path.realpath(secret)), seen)

    @unittest.skipUnless(os.name == "nt", "UNC paths are a Windows form")
    def test_unc_ref_never_reaches_isfile_or_realpath(self):
        seen = []
        real_isfile, real_realpath = os.path.isfile, os.path.realpath

        def stub(real, unc_answer):
            def call(path, *args, **kwargs):
                seen.append(path)
                return unc_answer if "localhost" in path else real(path, *args, **kwargs)
            return call

        with tempfile.TemporaryDirectory() as d:
            _write(d, "app.py", _lines(10))
            doc = _doc(d, [_finding(id="f1", file=UNC), _finding(id="f2", source_ref=UNC + ":1"),
                           _finding(id="f3", sink_ref=UNC + ":2")])
            for extra in ([], ["--windows"]):
                with mock.patch("os.path.isfile", stub(real_isfile, False)):
                    with mock.patch("os.path.realpath", stub(real_realpath, UNC)):
                        code, out = _main_quiet([doc, d] + extra)
                self.assertEqual(code, 1, out)
        self.assertEqual([p for p in seen if "localhost" in p], [])



class TestSnippetMatching(unittest.TestCase):
    """Failing cases for the checks that catch a fabricated or misplaced snippet."""

    def _check(self, source, finding):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "app.py", source)
            return _run([_doc(d, [finding]), d])

    def test_splice_of_non_adjacent_lines_is_a_snippet_violation(self):
        proc = self._check(_lines(10), _finding(line_start=4, line_end=6, code_snippet="line 4\nline 6"))
        self.assertEqual(proc.returncode, 1, proc.stdout)
        self.assertIn("f1: code_snippet: does not appear verbatim", proc.stdout)
        self.assertIn("\n1 violation(s)", proc.stdout)

    def test_range_that_does_not_bracket_the_snippet_is_a_line_violation(self):
        cases = {"range after it": (_finding(line_start=7, line_end=8), "7-8", "5-5"),
                 "range covering half": (_finding(code_snippet="line 4\nline 5"), "5-5", "4-5"),
                 "range ending early": (_finding(line_start=4, line_end=5, code_snippet="line 5\nline 6"), "4-5", "5-6")}
        for label, (finding, cited, found) in cases.items():
            with self.subTest(label):
                proc = self._check(_lines(10), finding)
                self.assertEqual(proc.returncode, 1, proc.stdout)
                self.assertIn("f1: line_start/line_end: cited range %s does not bracket the actual occurrence "
                              "of code_snippet in app.py (found at line(s) %s)" % (cited, found), proc.stdout)
                self.assertIn("\n1 violation(s)", proc.stdout)

    def test_trailing_comment_is_tolerated_only_on_the_source_side(self):
        one = dict(line_start=1, line_end=1, source_ref="app.py:1", sink_ref="app.py:1")
        cases = [(b"x = 1  # nosec\n", "x = 1", 0),  # a pragma left out of the snippet
                 (b"x = 1  # y = 2\n", "y = 2", 1),  # code that only exists inside a comment
                 (b"x = 1\n", "x = 1  # nosec", 1),  # a comment the source does not have
                 (b"url = base#frag\n", "url = base", 1)]  # a # with no space before it is code
        for source, snippet, code in cases:
            with self.subTest(source=source, snippet=snippet):
                proc = self._check(source, _finding(code_snippet=snippet, **one))
                self.assertEqual(proc.returncode, code, proc.stdout)
                if code:
                    self.assertIn("f1: code_snippet: does not appear verbatim", proc.stdout)


# (path under the fixture, 1-based line) of each fabricated credential; values are read at run time and never printed
CREDENTIALS = [("app/config.py", 15), ("build/deploy.sh", 6)]


def _credential(rel, line):
    with open(os.path.join(FIXTURE, *rel.split("/")), encoding="utf-8") as fh:
        return fh.read().split("\n")[line - 1].split('"')[1]


class TestRedactedCredential(unittest.TestCase):
    """A snippet line may stand `[REDACTED]` in for each quoted credential literal's contents, or last, after `=` or `:` outside any literal, an unquoted token."""

    def test_redacted_fixture_key_line_matches(self):
        with open(RUNS[0], encoding="utf-8") as fh:
            finding = next(f for f in json.load(fh)["findings"] if f["file"] == "app/config.py")
        with open(os.path.join(FIXTURE, "app", "config.py"), encoding="utf-8") as fh:
            source = fh.read().split("\n")[finding["line_start"] - 1]
        # the value is never written here or printed: the redacted line is built from the source at run time
        before, value, after = source.split('"', 2)
        self.assertTrue(value)
        redacted = '%s"[REDACTED]"%s' % (before, after)
        self.assertFalse(value in redacted)  # not assertNotIn, whose message would print the value
        with tempfile.TemporaryDirectory() as d:
            proc = _run([_doc(d, [dict(finding, code_snippet=redacted)]), FIXTURE])
        self.assertEqual(proc.returncode, 0, proc.stdout)

    def test_committed_evidence_holds_no_credential(self):
        for rel, line in CREDENTIALS:
            value = _credential(rel, line)
            self.assertTrue(value, rel)
            for parent, _, names in os.walk(os.path.join(FIXTURE, "security-scan")):
                for name in names:
                    with open(os.path.join(parent, name), encoding="utf-8") as fh:
                        leaked = value in fh.read()
                    self.assertFalse(leaked, "%s holds the credential from %s" % (name, rel))  # names files, never the value

    def test_no_tracked_file_holds_part_of_the_credential(self):
        try:
            listed = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True).stdout
        except (OSError, subprocess.CalledProcessError):
            self.skipTest("git is not available or this is not a checkout")
        for rel, line in CREDENTIALS:
            value = _credential(rel, line)
            self.assertTrue(value, rel)
            parts = {value[i:i + 8].encode("utf-8") for i in range(len(value) - 7)}
            leaked = []
            for name in filter(None, listed.decode("utf-8").split("\0")):
                if name == "tests/fixtures/vulnerable-app/" + rel:
                    continue
                with open(os.path.join(ROOT, name), "rb") as fh:
                    data = fh.read()
                if any(part in data for part in parts):
                    leaked.append(name)
            self.assertEqual(leaked, [], rel)  # file names only, never the value

    def test_marker_stands_only_where_the_masker_puts_it(self):
        py, env, yml = "a.py", ".env", "a.yml"
        cases = [(py, 'API_KEY = "abc123"', 'API_KEY = "[REDACTED]"', True),
                 (py, 'API_KEY = "abc123"  # nosec', 'API_KEY = "[REDACTED]"', True),  # with a pragma left out
                 (py, 'API_KEY = "abc123"', 'API_KEY = "abc123"', False),  # an unmasked credential
                 (py, 'os.system(cmd)', 'os.system(cmd)', True),  # a line the masker leaves alone
                 (py, 'API_KEY = "abc123"', 'TOKEN = "[REDACTED]"', False),  # missing prefix
                 (py, 'API_KEY = "abc123"', 'API_KEY = "[REDACTED]";', False),  # missing suffix
                 (py, 'API_KEY = ""', 'API_KEY = "[REDACTED]"', False),  # empty literal
                 (py, 'ab', 'ab[REDACTED]b', False),
                 (py, 'API_KEY = "abc123"', '[REDACTED]', False),  # a bare marker line
                 (py, 'os.system(cmd)', 'os.system([REDACTED])', False),  # code, not a credential
                 (py, 'ENV SECRET_KEY abc123', 'ENV SECRET_KEY [REDACTED]', False),  # not where the masker puts it
                 ("Dockerfile", 'ENV SECRET_KEY abc123', 'ENV SECRET_KEY [REDACTED]', True),
                 (py, 'safe = shlex.quote(cmd)', 'safe = [REDACTED]', False),
                 (py, 'if user.is_admin: os.system(cmd)', 'if user.is_admin: [REDACTED]', False),
                 (env, 'SECRET_KEY=abc123', 'SECRET_KEY=[REDACTED]', True),
                 (env, 'API_KEY=abc123  # live', 'API_KEY=[REDACTED]', True),  # before a trailing comment
                 (env, 'API_KEY=', 'API_KEY=[REDACTED]', False),  # no value
                 (env, 'API_KEY=abc123;run(x)', 'API_KEY=[REDACTED];run(x)', False),  # the masker takes the token
                 (env, 'API_KEY=  # empty', 'API_KEY=[REDACTED]', False),
                 (yml, 'token: abc123', 'token: [REDACTED]', True),
                 (yml, 'token: abc123  # rotate', 'token: [REDACTED]', True),
                 (yml, 'password:  # set from vault', 'password: [REDACTED]', False),  # a comment, not a value
                 (py, 'URL = "postgres://u:pw@h/db"', 'URL = "postgres://u:[REDACTED]@h/db"', True),  # the password
                 (py, 'URL = "postgres://u:pw@h/db"', 'URL = "[REDACTED]"', False),
                 (py, 'URL = "postgres://u:pw@h/db"', 'URL = "postgres://u:[REDACTED]', False),
                 (py, 'H = {"Authorization": "Bearer abc123"}', 'H = {"Authorization": "[REDACTED]"}', False),
                 (py, 'H = {"Authorization": "Bearer abc123"}', 'H = {"Authorization": "Bearer [REDACTED]"}', True),
                 (py, 'H = {"Authorization": "Bearer abc123"}', 'H = {"Authorization": [REDACTED]', False),
                 (py, "API_KEY = 'abc123\"", "API_KEY = '[REDACTED]\"", False),  # quotes that do not pair
                 (py, 'API_KEY = "a" + run(x) + "b"', 'API_KEY = "[REDACTED]"', False),
                 (py, 'API_KEY = "a" + run(x) + "b"', 'API_KEY = [REDACTED]', False),
                 (py, 'run("a" + cmd + "b")', 'run("[REDACTED]"[REDACTED]"[REDACTED]")', False),
                 (py, "x = 'a' + shlex.quote(cmd) + 'b'", "x = '[REDACTED]'[REDACTED]'[REDACTED]'", False),
                 (py, 'API_KEY = "a\\"b"', 'API_KEY = "[REDACTED]"', True),  # an escaped quote inside the value
                 (py, 'TOKEN = ("k1", "k2")', 'TOKEN = ("[REDACTED]", "[REDACTED]")', True),  # two values
                 (py, "TOKEN = ('k1', 'k2')  # nosec", "TOKEN = ('[REDACTED]', '[REDACTED]')", True),
                 (py, 'TOKEN = ("k1", "")', 'TOKEN = ("[REDACTED]", "[REDACTED]")', False),  # the second empty
                 (py, 'TOKEN = ("k1", "k2")', 'TOKEN = ("[REDACTED]", "k2", "[REDACTED]")', False),
                 (py, 'cursor.execute("SELECT * FROM users WHERE id=" + uid + "")',
                  'cursor.execute("SELECT * FROM users WHERE id=[REDACTED]', False),
                 (py, 'cmd = "DB_PASSWORD=abc node app.js"', 'cmd = "DB_PASSWORD=[REDACTED] node app.js"', True),
                 (py, 'cmd = "run abc node"', 'cmd = "run [REDACTED] node"', False),
                 (py, "api_key = b'abc'", "api_key = b'[REDACTED]'", True),  # prefixed literal
                 ("a.cs", 'pwd = @"a""b";', 'pwd = @"[REDACTED]";', True),  # C# verbatim literal
                 (py, 'e = "API_KEY = \\"abc\\" x"', 'e = "API_KEY = \\"[REDACTED]\\" x"', True),  # escaped JSON
                 (py, 'q = `SELECT * FROM t WHERE id=`+uid', 'q = `SELECT * FROM t WHERE id=[REDACTED]', False)]
        for path, source, snippet, expected in cases:
            with self.subTest(path=path, source=source, snippet=snippet):
                self.assertIs(mod._line_matches(mod.mask_lines([source], path)[0], snippet), expected)

    def test_fabricated_markers_rejected_for_every_file_type(self):
        # reviewer probe chk_head.py: a marker the masker never puts there fails whatever rules the file takes
        cases = [("subprocess.run(args, shell=False)", "subprocess.run(args, shell=[REDACTED]"),
                 ("yaml.load(f, Loader=yaml.SafeLoader)", "yaml.load(f, Loader=[REDACTED]"),
                 ("return render_template_string(escape(name))", "return [REDACTED]"),
                 ("cur.execute(query, (uid,))", "cur.execute(query, [REDACTED]"),
                 ("if not is_safe_url(next): abort(400)", "if not [REDACTED] abort(400)"),
                 ("path = os.path.basename(user_input)", "path = [REDACTED]"),
                 ("x=sanitize(x)", "[REDACTED]"),
                 ("cmd = shlex.quote(cmd)", "[REDACTED] = [REDACTED]"),
                 ("requests.get(url, verify=True)", "requests.get(url, verify=[REDACTED]"),
                 ('h = hashlib.new("sha256")', 'h = hashlib.new("[REDACTED]")'),
                 ('jwt.decode(t, k, algorithms=["HS256"])', 'jwt.decode(t, k, algorithms=["[REDACTED]"])'),
                 ('cur.execute("SELECT * FROM t WHERE id = %s", (uid,))', 'cur.execute("[REDACTED]", (uid,))'),
                 ("app.run(debug=False)", "app.run(debug=[REDACTED]"),
                 ("    return escape(value)", "    return [REDACTED]"),
                 ("const html = DOMPurify.sanitize(input);", "const html = [REDACTED]"),
                 ("el.textContent = userInput;", "el.textContent = [REDACTED]"),
                 ("autoescape=True,", "autoescape=[REDACTED]"),
                 ("@login_required", "[REDACTED]"),
                 ("csrf.protect(app)", "[REDACTED]")]
        for source, snippet in cases:
            for path in ("app/x.py", "a.js", ".env", "a.yml", "README.md", "a.sh", "Dockerfile", "noext"):
                with self.subTest(source=source, path=path):
                    self.assertFalse(mod._line_matches(mod.mask_lines([source], path)[0].strip(), snippet))

    def test_masked_by_the_whole_file(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "app.yml", b"db:\n  password: |\n    s3cretValue99\n  user: app\n")
            _write(d, "id_rsa", b"-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAq8Zr\n-----END RSA PRIVATE KEY-----\n")
            for name, line, snippet, ok in (("app.yml", 3, "[REDACTED]", True), ("app.yml", 3, "s3cretValue99", False),
                                            ("app.yml", 2, "password: |", True),
                                            ("id_rsa", 1, "-----BEGIN RSA PRIVATE KEY-----", True),
                                            ("id_rsa", 2, "MIIEowIBAAKCAQEAq8Zr", False)):  # a dropped body line
                with self.subTest(name=name, snippet=snippet):
                    problems = []
                    mod.check_finding(_finding(file=name, line_start=line, line_end=line, code_snippet=snippet,
                                               source_ref="%s:%d" % (name, line), sink_ref="%s:%d" % (name, line)),
                                      d, problems)
                    self.assertEqual(problems == [], ok, problems)
                    self.assertFalse(not ok and snippet in " ".join(problems))


class TestWindowContent(unittest.TestCase):
    """What a window line may hold: numbered by CRLF, LF or lone CR (not FF, VT, NEL), no control characters, a length cap."""

    def test_form_feed_does_not_skew_line_numbers(self):
        # FF, VT, NEL and U+2028 all break lines for str.splitlines() but not for an editor
        odd = (bytes([0x0C]) + b"b" + bytes([0x0B]) + b"c" + bytes([0xC2, 0x85]) + b"d"
               + bytes([0xE2, 0x80, 0xA8]) + b"e")
        with tempfile.TemporaryDirectory() as d:
            _write(d, "app.py", b"line 1\nline 2\nline 3a" + odd + b"\nline 4\nline 5\nline 6\n")
            window = mod.windows_for_finding({"source_ref": "app.py:5"}, d, radius=0)
            cited = _run([_doc(d, [_finding()]), d])
            past_end = _run([_doc(d, [_finding(id="f2", line_end=8, sink_ref="app.py:8")]), d])
        self.assertEqual(window, "### app.py:5-5\n    5| line 5")
        self.assertEqual(cited.returncode, 0, cited.stdout)
        self.assertEqual(past_end.returncode, 1, past_end.stdout)
        self.assertIn("f2: line_end: 8 is out of range for app.py (6 lines)", past_end.stdout)
        self.assertIn("f2: sink_ref: line 8 does not exist in 'app.py' (6 lines)", past_end.stdout)

    def test_crlf_source_keeps_numbering_and_prints_clean_lines(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "app.py", CRLF.join([b"line 1", b"line 2", b"line 3", b""]))
            window = mod.windows_for_finding({"source_ref": "app.py:3"}, d)
            doc = _doc(d, [_finding(line_start=3, line_end=3, code_snippet="line 3",
                                    source_ref="app.py:3", sink_ref="app.py:3")])
            plain = _run([doc, d])
        self.assertEqual(window, "### app.py:1-3\n    1| line 1\n    2| line 2\n    3| line 3")
        self.assertEqual(plain.returncode, 0, plain.stdout)

    def test_cr_only_source_breaks_lines_like_an_editor(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "app.py", b"import os\rdef f(x):\r    os.system(x)\r")
            doc = _doc(d, [_finding(line_start=2, line_end=3, code_snippet="def f(x):\n    os.system(x)",
                                    source_ref="app.py:2", sink_ref="app.py:3")])
            plain = _run([doc, d])
            window = mod.windows_for_finding({"source_ref": "app.py:2"}, d, radius=0)
        self.assertEqual(plain.returncode, 0, plain.stdout)
        self.assertEqual(window, "### app.py:2-2\n    2| def f(x):")

    def test_long_lines_are_capped(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "min.js", b"\n".join([b"x" * 500, b"y" * 501, b"z" * 2000]) + b"\n")
            out = mod.windows_for_finding({"source_ref": "min.js:2"}, d)
        cut = chr(0x2026)
        self.assertEqual(out.splitlines()[1:], ["    1| " + "x" * 500,
                                                 "    2| " + "y" * 500 + cut + "[+1 chars]",
                                                 "    3| " + "z" * 500 + cut + "[+1500 chars]"])

    def test_control_characters_are_replaced_in_windows(self):
        raw = b"a" + bytes([0]) + b"b" + bytes([0x1B]) + b"[31mc" + bytes([9]) + b"d"  # NUL and ESC go; the tab stays
        with tempfile.TemporaryDirectory() as d:
            _write(d, "app.py", b"line 1\n" + raw + b"\nline 3\n")
            out = mod.windows_for_finding({"source_ref": "app.py:2"}, d, radius=0)
        bad = chr(0xFFFD)
        self.assertEqual(out, "### app.py:2-2\n    2| a" + bad + "b" + bad + "[31mc" + chr(9) + "d")


def _git_repo(d, name, data):
    """Commit name=data, then delete it at HEAD; return the first commit id."""
    def git(*a):
        return subprocess.run(["git", "-C", d, "-c", "user.name=t", "-c", "user.email=t@example.invalid"] + list(a),
                              capture_output=True, encoding="utf-8", check=True).stdout.strip()
    git("init", "-q")
    _write(d, name, data)
    git("add", name)
    git("commit", "-q", "-m", "c1")
    commit = git("rev-parse", "HEAD")
    git("rm", "-q", name)
    git("commit", "-q", "-m", "c2")
    return commit


class TestCommitPinned(unittest.TestCase):
    SRC = b"import os\nAPI_KEY = 'abc123'\nprint(1)\n"

    def _check(self, d, sha, **fields):
        base = {"commit": sha, "file": "cfg.py", "line_start": 2, "line_end": 2,
                "code_snippet": "API_KEY = '[REDACTED]'", "source_ref": "cfg.py:2", "sink_ref": "cfg.py:2"}
        base.update(fields)
        problems = []
        mod.check_finding(dict(_finding(), **base), d, problems)
        return problems

    def test_commit_pinned_snippet(self):
        with tempfile.TemporaryDirectory() as d:
            commit = _git_repo(d, "cfg.py", self.SRC)
            self.assertFalse(os.path.exists(os.path.join(d, "cfg.py")))
            self.assertEqual(self._check(d, commit), [])
            wrong = self._check(d, commit, code_snippet="API_KEY = 'zzz'")
            self.assertTrue(any("code_snippet" in p for p in wrong), wrong)
            raw = self._check(d, commit, code_snippet="API_KEY = 'abc123'")  # the blob is masked like a file
            self.assertTrue(any("unredacted credential" in p for p in raw), raw)

    def test_missing_path_or_bad_commit_reported_not_raised(self):
        with tempfile.TemporaryDirectory() as d:
            commit = _git_repo(d, "cfg.py", self.SRC)
            for fields in ({"file": "gone.py"}, {"commit": "0" * 40}, {"commit": "abc"}, {"commit": "--output=x"}):
                with self.subTest(fields=fields):
                    self.assertTrue(self._check(d, commit, **fields))

    def test_cli_and_windows_read_the_blob(self):
        with tempfile.TemporaryDirectory() as d:
            commit = _git_repo(d, "cfg.py", self.SRC)
            path = _doc(d, [_finding(commit=commit, file="cfg.py", line_start=2, line_end=2,
                                     code_snippet="API_KEY = '[REDACTED]'",
                                     source_ref="cfg.py:2", sink_ref="cfg.py:2")])
            r = _run([path, d, "--windows", "1"])
            self.assertEqual(r.returncode, 0, r.stdout)
            self.assertIn("API_KEY = 'abc123'", r.stdout)


def _bundles(d, findings, skip=None, restored=()):
    """Run --write-bundles into d/s10; return (process, {name: parsed bundle}, {name: raw text})."""
    out = os.path.join(d, "s10")
    args = [_doc(d, findings), d, "--write-bundles", out]
    if skip is not None:
        skip_path, s5_path = os.path.join(d, "skip.json"), os.path.join(d, "s5.json")
        with open(skip_path, "w", encoding="utf-8") as fh:
            json.dump(skip, fh)
        with open(s5_path, "w", encoding="utf-8") as fh:
            json.dump({"restored": list(restored)}, fh)
        args += ["--skip-ids", skip_path, "--restored", s5_path]
    proc = _run(args)
    raw = {}
    for name in sorted(n for n in os.listdir(out) if n.endswith(".json")) if os.path.isdir(out) else []:
        with open(os.path.join(out, name), encoding="utf-8") as fh:
            raw[name] = fh.read()
    return proc, {name: json.loads(text) for name, text in raw.items()}, raw


class TestBundles(unittest.TestCase):
    """--write-bundles: per-file groups of five or fewer, no source text, ranges for the agent to read."""

    def test_bundle_has_no_source_text(self):
        src = "".join("marker_%02d = compute_%02d()\n" % (n, n) for n in range(1, 41))
        snippet = "marker_20 = compute_20()"
        with tempfile.TemporaryDirectory() as d:
            _write(d, "app.py", src.encode("utf-8"))
            f = _finding(line_start=20, line_end=20, code_snippet=snippet,
                         source_ref="app.py:5", sink_ref="app.py:20")
            proc, bundles, raw = _bundles(d, [f])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(proc.stdout, "group-1: f1\n")
        self.assertEqual(list(bundles), ["group-1.json"])
        # the record's own code_snippet is the only quoted source; no other line of the file appears
        for line in src.splitlines():
            if line != snippet:
                self.assertNotIn(line, raw["group-1.json"])
        self.assertEqual(bundles["group-1.json"], {
            "findings": [f], "precheck": ["f1: pre-check passed (checks 1 and 10)"],
            "ranges": [{"path": "app.py", "start": 1, "end": 40}]})

    def test_overlapping_ranges_merged(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "app.py", _lines(100))
            _write(d, "lib.py", _lines(100))
            f1 = _finding(id="f1", line_start=10, line_end=10, code_snippet="line 10",
                          source_ref="app.py:10", sink_ref="app.py:10")
            f2 = _finding(id="f2", line_start=50, line_end=50, code_snippet="line 50",
                          source_ref="lib.py:5", sink_ref="app.py:50")
            proc, bundles, _ = _bundles(d, [f1, f2])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(proc.stdout, "group-1: f1 f2\n")
        # app.py 1-40 and 20-80 overlap across the two findings, so they merge
        self.assertEqual(bundles["group-1.json"]["ranges"],
                         [{"path": "app.py", "start": 1, "end": 80}, {"path": "lib.py", "start": 1, "end": 35}])

    def test_skip_ids_still_checked(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "app.py", _lines(10))
            bad = _finding(id="f1", code_snippet="not in the file")
            good = _finding(id="f2")
            fresh = _finding(id="f3")
            proc, bundles, _ = _bundles(d, [bad, good, fresh], skip=["f1", "f2"], restored=[bad, good])
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        lines = proc.stdout.splitlines()
        self.assertTrue(lines[0].startswith("f1: code_snippet: does not appear verbatim"), proc.stdout)
        # a pre-check violation voids the skip: f1 is bundled, the passing skip-listed f2 is not
        self.assertEqual(lines[1:], ["group-1: f1 f3"])
        self.assertEqual([f["id"] for f in bundles["group-1.json"]["findings"]], ["f1", "f3"])
        self.assertEqual(bundles["group-1.json"]["precheck"],
                         [lines[0], "f3: pre-check passed (checks 1 and 10)"])

    def test_s7_also_seen_at_voids_skip(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "app.py", _lines(10))
            same = _finding(id="f1", also_seen_at=[])
            grown = _finding(id="f2", also_seen_at=["app.py:6"])  # s7 collapsed a new location into it
            unlisted = _finding(id="f3")  # skip-listed but not among the restored records
            proc, bundles, _ = _bundles(d, [same, grown, unlisted], skip=["f1", "f2", "f3"],
                                        restored=[same, dict(grown, also_seen_at=[])])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(proc.stdout, "group-1: f2 f3\n")
        self.assertEqual(sorted(bundles), ["group-1.json"])

    def test_commit_finding_bundle(self):
        with tempfile.TemporaryDirectory() as d:
            commit = _git_repo(d, "cfg.py", TestCommitPinned.SRC)
            fields = dict(commit=commit, file="cfg.py", line_start=2, line_end=2,
                          source_ref="cfg.py:2", sink_ref="cfg.py:2")
            ok = _finding(id="f1", code_snippet="API_KEY = '[REDACTED]'", **fields)
            wrong = _finding(id="f2", code_snippet="API_KEY = 'zzz'", **fields)
            proc, bundles, raw = _bundles(d, [ok, wrong])
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertEqual(proc.stdout.splitlines()[-1], "group-1: f1 f2")
        bundle = bundles["group-1.json"]
        self.assertEqual([f["commit_check"] for f in bundle["findings"]], ["pass", "fail"])
        self.assertEqual(bundle["ranges"], [])
        self.assertNotIn("import os", raw["group-1.json"])

    def test_groups_split_by_file_and_size(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "app.py", _lines(10))
            _write(d, "lib.py", _lines(10))
            os.mkdir(os.path.join(d, "s10"))
            _write(os.path.join(d, "s10"), "group-9.json", b"{}")
            _write(os.path.join(d, "s10"), "keep.txt", b"x")
            app = [_finding(id="a%d" % n) for n in range(1, 7)]
            lib = _finding(id="b1", file="lib.py", source_ref="lib.py:5", sink_ref="lib.py:5")
            proc, bundles, _ = _bundles(d, app[:3] + [lib] + app[3:])
            kept = os.path.exists(os.path.join(d, "s10", "keep.txt"))
            bad = [_run([_doc(d, app), d] + extra) for extra in
                   (["--write-bundles"], ["--write-bundles", d, "--skip-ids"], ["--write-bundles", d, "--windows"],
                    ["--write-bundles", d, "--restored"], ["--write-bundles", d, "--write-bundles", d],
                    ["--write-bundles", d, "--skip-ids", os.path.join(d, "missing.json")],
                    ["--write-bundles", d, "--restored", os.path.join(d, "missing.json")])]
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(proc.stdout.splitlines(),
                         ["group-1: a1 a2 a3 a4 a5", "group-2: a6", "group-3: b1"])
        self.assertEqual(sorted(bundles), ["group-1.json", "group-2.json", "group-3.json"])
        self.assertTrue(kept)
        for p in bad:
            self.assertEqual(p.returncode, 2, p.stdout)
            self.assertNotIn("Traceback", p.stderr)


if __name__ == "__main__":
    unittest.main()
