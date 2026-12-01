#!/usr/bin/env python3
"""Test suite for assets/file_hash.py."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
ASSETS = os.path.join(ROOT, "skills", "security-scan", "assets")
sys.path.insert(0, ASSETS)

import file_hash as mod  # noqa: E402

CLI = os.path.join(ASSETS, "file_hash.py")
BS = chr(92)  # backslash, spelled out so the UNC path below is unambiguous
UNC = BS * 2 + "localhost" + BS + "share" + BS + "x.txt"  # this PC only
EMPTY_PRIOR = b'{"findings": []}'


def _write(root, name, data):
    with open(os.path.join(root, name), "wb") as fh:
        fh.write(data)


def _finding(finding_id, path, data):
    return {"id": finding_id,
            "cited_file_hashes": [{"path": path, "sha256": mod.normalised_sha256(data)}]}


def _run(args, env=None):
    return subprocess.run([sys.executable, CLI] + args, capture_output=True, encoding="utf-8", env=env)


class TestNormalisedSha256(unittest.TestCase):
    def test_crlf_and_lf_hash_identical(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "crlf.txt", b"a\r\nb\r\n")
            _write(d, "lf.txt", b"a\nb\n")
            (_, crlf), (_, lf) = mod.hash_files(d, ["crlf.txt", "lf.txt"])
        self.assertEqual(crlf, lf)

    def test_different_content_differs(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a.txt", b"a\nb\n")
            _write(d, "b.txt", b"a\nc\n")
            (_, a), (_, b) = mod.hash_files(d, ["a.txt", "b.txt"])
        self.assertNotEqual(a, b)

    def test_lone_cr_normalised(self):
        self.assertEqual(mod.normalised_sha256(b"a\rb"), mod.normalised_sha256(b"a\nb"))

    def test_hashes_binary_without_decoding(self):
        data = bytes(range(256)) + b"\xef\xbb\xbf"  # every byte value, then a UTF-8 BOM
        with tempfile.TemporaryDirectory() as d:
            _write(d, "blob.bin", data)
            digest = mod.hash_files(d, ["blob.bin"])[0][1]
        self.assertEqual(len(digest), 64)
        self.assertTrue(all(c in "0123456789abcdef" for c in digest))


class TestHashFiles(unittest.TestCase):
    def test_missing_path_raises(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(FileNotFoundError) as cm:
                mod.hash_files(d, ["nope.py"])
        self.assertIn("nope.py", str(cm.exception))

    def test_path_outside_root_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            root = os.path.join(d, "repo")
            os.mkdir(root)
            _write(d, "outside.txt", b"x\n")  # exists, so only the containment check can reject it
            rels = ["../outside.txt", os.path.join(d, "outside.txt")]
            if os.name == "nt":
                rels.append(UNC)
            for rel in rels:
                with self.subTest(path=rel):
                    with self.assertRaises(FileNotFoundError):
                        mod.hash_files(root, [rel])
                    proc = _run([root, rel])
                    self.assertEqual(proc.returncode, 2, proc.stderr)

    @unittest.skipUnless(os.name == "nt", "UNC paths are Windows-only")
    def test_unc_path_never_touches_filesystem(self):
        # realpath would open the UNC path, so the lexical check must reject it before that call
        with mock.patch("os.path.realpath", side_effect=AssertionError("filesystem touched")):
            with self.assertRaises(FileNotFoundError):
                mod.hash_files(".", [UNC])


class TestCli(unittest.TestCase):
    def test_cli_prints_path_tab_hash(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a.py", b"x = 1\n")
            _write(d, "b.py", b"y = 2\n")
            proc = _run([d, "a.py", "b.py"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.splitlines(), [
            "a.py\t" + mod.normalised_sha256(b"x = 1\n"),
            "b.py\t" + mod.normalised_sha256(b"y = 2\n"),
        ])

    def test_cli_non_ascii_path_no_traceback(self):
        name = "%s%s.py" % (chr(0x142), chr(0x4E2D))  # l-stroke and CJK: neither fits in cp1252
        with tempfile.TemporaryDirectory() as d:
            _write(d, name, b"x = 1\n")
            narrow = dict(os.environ, PYTHONIOENCODING="cp1252")  # a narrow stdout, as on a Windows pipe
            proc = _run([d, name], env=narrow)
        self.assertNotIn("Traceback", proc.stderr)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.splitlines(), [name + "\t" + mod.normalised_sha256(b"x = 1\n")])

    def test_cli_missing_path_exits_2(self):
        with tempfile.TemporaryDirectory() as d:
            proc = _run([d, "nope.py"])
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertIn("nope.py", proc.stderr)

    def test_compare_missing_prior_exits_2(self):
        with tempfile.TemporaryDirectory() as d:
            proc = _run(["--compare", os.path.join(d, "nope.json"), d])
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_compare_cli_mixed_prior(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a.py", b"x = 1\n")
            _write(d, "b.py", b"y = 2\n")
            _write(d, "c.py", b"z = 3\r\n")
            prior = {"findings": [
                _finding("aaaa1111bbbb2222", "a.py", b"x = 1\n"),
                _finding("bbbb1111bbbb2222", "b.py", b"y = 2\n"),
                _finding("cccc1111bbbb2222", "c.py", b"z = 3\r\n"),
            ]}
            with open(os.path.join(d, "prior.json"), "w", encoding="utf-8") as fh:
                json.dump(prior, fh)
            _write(d, "a.py", b"x = 9\n")  # one byte changed
            _write(d, "c.py", b"z = 3\n")  # CRLF to LF only: must not count as changed
            proc = _run(["--compare", os.path.join(d, "prior.json"), d])
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout.replace("\r", ""), "aaaa1111bbbb2222\n")
            _write(d, "a.py", b"x = 1\n")
            _write(d, "c.py", b"z = 3\r\n")  # original bytes again: nothing changed
            proc = _run(["--compare", os.path.join(d, "prior.json"), d])
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout, "")

    def test_compare_cli_lists_every_changed_id(self):
        with tempfile.TemporaryDirectory() as d:
            for name in ("a.py", "b.py", "c.py", "d.py"):
                _write(d, name, b"v = 1\n")
            prior = {"findings": [
                _finding("cccc1111bbbb2222", "a.py", b"v = 1\n"),
                _finding("aaaa1111bbbb2222", "b.py", b"v = 1\n"),  # stays unchanged
                _finding("dddd1111bbbb2222", "c.py", b"v = 1\n"),
                _finding("bbbb1111bbbb2222", "d.py", b"v = 1\n"),
            ]}
            with open(os.path.join(d, "prior.json"), "w", encoding="utf-8") as fh:
                json.dump(prior, fh)
            for name in ("a.py", "c.py", "d.py"):
                _write(d, name, b"v = 2\n")  # changed by one byte
            proc = _run(["--compare", os.path.join(d, "prior.json"), d])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.replace("\r", "").splitlines(),
                         ["cccc1111bbbb2222", "dddd1111bbbb2222", "bbbb1111bbbb2222"])

    def test_compare_error_classes_exit_2(self):
        cases = {
            "invalid JSON": (b"{", "root"),
            "top-level list": (b"[]", "root"),
            "findings is a string": (b'{"findings": "x"}', "root"),
            "finding id not a string": (b'{"findings": [{"id": 5, "cited_file_hashes": []}]}', "root"),
            "finding without id": (b'{"findings": [{"cited_file_hashes": []}]}', "root"),
            "deeply nested JSON": (b"[" * 200000, "root"),
            "root is a file": (EMPTY_PRIOR, "file"),
            "root is missing": (EMPTY_PRIOR, "missing"),
        }
        with tempfile.TemporaryDirectory() as d:
            _write(d, "root.txt", b"")
            roots = {"root": d, "file": os.path.join(d, "root.txt"),
                     "missing": os.path.join(d, "no-such-root")}
            for label, (body, root_kind) in cases.items():
                with self.subTest(case=label):
                    _write(d, "prior.json", body)
                    proc = _run(["--compare", os.path.join(d, "prior.json"), roots[root_kind]])
                    self.assertEqual(proc.returncode, 2, proc.stderr)
                    self.assertEqual(proc.stdout, "")

    def test_compare_non_hex_id_exits_2(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a.py", b"x = 1\n")
            prior = {"findings": [
                _finding("aaaa1111bbbb2222", "a.py", b"x = 0\n"),  # changed, so it would print first
                _finding("not-hex", "a.py", b"x = 1\n"),
            ]}
            _write(d, "prior.json", json.dumps(prior).encode("utf-8"))
            proc = _run(["--compare", os.path.join(d, "prior.json"), d])
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertEqual(proc.stdout, "")


class TestChangedFindings(unittest.TestCase):
    def test_compare_lists_changed_only(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a.py", b"x = 1\n")
            _write(d, "b.py", b"y = 2\n")
            prior = {"findings": [_finding("aaaa1111bbbb2222", "a.py", b"x = 1\n"),
                                  _finding("cccc3333dddd4444", "b.py", b"y = 2\n")]}
            _write(d, "b.py", b"y = 3\n")
            self.assertEqual(mod.changed_findings(prior, d), ["cccc3333dddd4444"])

    def test_compare_treats_missing_prior_hashes_as_changed(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a.py", b"x = 1\n")
            prior = {"findings": [{"id": "aaaa1111bbbb2222"}]}
            self.assertEqual(mod.changed_findings(prior, d), ["aaaa1111bbbb2222"])

    def test_compare_missing_cited_file_is_changed(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a.py", b"x = 1\n")
            prior = {"findings": [_finding("aaaa1111bbbb2222", "a.py", b"x = 1\n")]}
            os.remove(os.path.join(d, "a.py"))
            self.assertEqual(mod.changed_findings(prior, d), ["aaaa1111bbbb2222"])

    def test_compare_duplicate_path_any_mismatch_is_changed(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a.py", b"x = 1\n")
            prior = {"findings": [{"id": "aaaa1111bbbb2222", "cited_file_hashes": [
                {"path": "a.py", "sha256": mod.normalised_sha256(b"x = 1\n")},  # current
                {"path": "a.py", "sha256": mod.normalised_sha256(b"x = 0\n")},  # stale
            ]}]}
            self.assertEqual(mod.changed_findings(prior, d), ["aaaa1111bbbb2222"])

    def test_compare_malformed_entries_are_changed_and_never_raise(self):
        shapes = ["s", [], [None], [5], [{"path": "a.py"}], [{"sha256": "0" * 64}],
                  [{"path": 5, "sha256": "0" * 64}], [{"path": "a\x00b.py", "sha256": "0" * 64}],
                  5, True, 1.5]
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a.py", b"x = 1\n")
            for shape in shapes:
                with self.subTest(cited_file_hashes=shape):
                    prior = {"findings": [{"id": "aaaa1111bbbb2222", "cited_file_hashes": shape}]}
                    self.assertEqual(mod.changed_findings(prior, d), ["aaaa1111bbbb2222"])

    def test_compare_uncited_file_is_changed(self):
        cited = {"file": "a.py", "source_ref": "b.py", "sink_ref": "c.py", "also_seen_at": "d.py"}
        with tempfile.TemporaryDirectory() as d:
            for name in cited.values():
                _write(d, name, b"v = 1\n")
            hashed_all = [{"path": n, "sha256": mod.normalised_sha256(b"v = 1\n")} for n in cited.values()]
            full = {"id": "bbbb1111bbbb2222", "file": "a.py", "source_ref": "b.py:1", "sink_ref": "c.py:2",
                    "also_seen_at": ["d.py:3"], "cited_file_hashes": hashed_all}
            self.assertEqual(mod.changed_findings({"findings": [full]}, d), [])
            for ref, name in cited.items():
                with self.subTest(unhashed=ref):
                    # every other cited file is hashed and unchanged, so only this ref can mark it changed
                    hashes = [h for h in hashed_all if h["path"] != name]
                    partial = dict(full, id="aaaa1111bbbb2222", cited_file_hashes=hashes)
                    prior = {"findings": [partial, full]}
                    self.assertEqual(mod.changed_findings(prior, d), ["aaaa1111bbbb2222"])
            # every file is hashed, so only the non-list also_seen_at can mark it changed
            stringly = dict(full, id="aaaa1111bbbb2222", also_seen_at="d.py:3")
            self.assertEqual(mod.changed_findings({"findings": [stringly, full]}, d), ["aaaa1111bbbb2222"])
            for name in ("a.py", "c.py", "d.py"):
                _write(d, name, b"v = 2\n")
            self.assertEqual(mod.changed_findings({"findings": [full]}, d), ["bbbb1111bbbb2222"])


def _git_repo(d, name, data, deleted=False):
    """Make a repo holding name=data at one commit; return the commit id."""
    def git(*a):
        return subprocess.run(["git", "-C", d, "-c", "user.name=t", "-c", "user.email=t@example.invalid"] + list(a),
                              capture_output=True, encoding="utf-8", check=True).stdout.strip()
    git("init", "-q")
    os.makedirs(os.path.dirname(os.path.join(d, name)), exist_ok=True)
    _write(d, name, data)
    git("add", name)
    git("commit", "-q", "-m", "c1")
    commit = git("rev-parse", "HEAD")
    if deleted:
        git("rm", "-q", name)
        git("commit", "-q", "-m", "c2")
    return commit


class TestCommitPinned(unittest.TestCase):
    def test_commit_pinned_hash(self):
        with tempfile.TemporaryDirectory() as d:
            commit = _git_repo(d, "old.py", b"k = 1\r\n", deleted=True)
            self.assertFalse(os.path.exists(os.path.join(d, "old.py")))
            rows = mod.hash_files(d, ["old.py"], commit)
            self.assertEqual(rows, [("old.py", mod.normalised_sha256(b"k = 1\n"))])

    def test_commit_pinned_subfolder_target(self):
        with tempfile.TemporaryDirectory() as d:
            commit = _git_repo(d, "sub/a.py", b"k = 2\n")
            self.assertEqual(mod.hash_files(os.path.join(d, "sub"), ["a.py"], commit)[0][1],
                             mod.normalised_sha256(b"k = 2\n"))

    def test_bad_commit_and_missing_path_fail_cleanly(self):
        with tempfile.TemporaryDirectory() as d:
            commit = _git_repo(d, "a.py", b"k = 1\n")
            for bad, path in (("--output=x", "a.py"), ("abc", "a.py"), ("0" * 40, "a.py"), (commit, "nope.py")):
                with self.subTest(commit=bad, path=path):
                    with self.assertRaises(OSError):
                        mod.hash_files(d, [path], bad)

    def test_pinned_finding_unchanged_after_delete(self):
        with tempfile.TemporaryDirectory() as d:
            commit = _git_repo(d, "old.py", b"k = 1\n", deleted=True)
            f = dict(_finding("aaaa1111bbbb2222", "old.py", b"k = 1\n"), file="old.py", commit=commit)
            self.assertEqual(mod.changed_findings({"findings": [f]}, d), [])
            plain = {k: v for k, v in f.items() if k != "commit"}
            self.assertEqual(mod.changed_findings({"findings": [plain]}, d), ["aaaa1111bbbb2222"])
            f["cited_file_hashes"][0]["sha256"] = "0" * 64
            self.assertEqual(mod.changed_findings({"findings": [f]}, d), ["aaaa1111bbbb2222"])

    def test_dotdot_empty_and_dot_paths_fail(self):
        with tempfile.TemporaryDirectory() as d:
            commit = _git_repo(d, "sub/a.py", b"k = 1\n")
            for path in ("../sub/a.py", "sub/../../x", "", ".", "./"):
                with self.subTest(path=path):
                    with self.assertRaises(OSError):
                        mod.hash_files(d, [path], commit)

    def test_textconv_is_not_applied(self):
        with tempfile.TemporaryDirectory() as d:
            raw = b"raw bytes\n"
            commit = _git_repo(d, "a.txt", raw)
            _write(d, ".gitattributes", b"*.txt diff=up\n")
            subprocess.run(["git", "-C", d, "config", "diff.up.textconv", "echo converted #"], check=True)
            self.assertEqual(mod.hash_files(d, ["a.txt"], commit)[0][1], mod.normalised_sha256(raw))

    def test_cli_commit_flag(self):
        with tempfile.TemporaryDirectory() as d:
            commit = _git_repo(d, "old.py", b"k = 1\n", deleted=True)
            r = _run(["--commit", commit, d, "old.py"])
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout.strip(), "old.py\t" + mod.normalised_sha256(b"k = 1\n"))
            self.assertEqual(_run(["--commit", "abc", d, "old.py"]).returncode, 2)

if __name__ == "__main__":
    unittest.main()
