#!/usr/bin/env python3
"""Test suite for assets/file_hash.py."""
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
ASSETS = os.path.join(ROOT, "skills", "security-scan", "assets")
sys.path.insert(0, ASSETS)

import file_hash as mod  # noqa: E402

CLI = os.path.join(ASSETS, "file_hash.py")


def _write(root, name, data):
    with open(os.path.join(root, name), "wb") as fh:
        fh.write(data)


def _finding(finding_id, path, data):
    return {"id": finding_id,
            "cited_file_hashes": [{"path": path, "sha256": mod.normalised_sha256(data)}]}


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


class TestCli(unittest.TestCase):
    def test_cli_prints_path_tab_hash(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a.py", b"x = 1\n")
            _write(d, "b.py", b"y = 2\n")
            proc = subprocess.run([sys.executable, CLI, d, "a.py", "b.py"],
                                  capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.splitlines(), [
            "a.py\t" + mod.normalised_sha256(b"x = 1\n"),
            "b.py\t" + mod.normalised_sha256(b"y = 2\n"),
        ])

    def test_cli_missing_path_exits_2(self):
        with tempfile.TemporaryDirectory() as d:
            proc = subprocess.run([sys.executable, CLI, d, "nope.py"],
                                  capture_output=True, text=True)
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertIn("nope.py", proc.stderr)

    def test_compare_missing_prior_exits_2(self):
        with tempfile.TemporaryDirectory() as d:
            proc = subprocess.run([sys.executable, CLI, "--compare", os.path.join(d, "nope.json"), d],
                                  capture_output=True, text=True)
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


if __name__ == "__main__":
    unittest.main()
