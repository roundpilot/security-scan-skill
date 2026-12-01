#!/usr/bin/env python3
"""Test suite for fixtures/build_fixture_repo.py."""
import hashlib
import os
import re
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
BUILDER = os.path.join(HERE, "fixtures", "build_fixture_repo.py")
HEX40 = re.compile(r"[0-9a-f]{40}")


def git(dest, *args):
    return subprocess.run(["git", "-C", dest] + list(args), capture_output=True, text=True, check=True).stdout


class BuildTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.dest = os.path.join(cls.tmp.name, "repo")
        cls.run_ = subprocess.run([sys.executable, "-I", BUILDER, cls.dest], capture_output=True, text=True)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_three_commits(self):
        self.assertEqual(self.run_.returncode, 0, self.run_.stderr)
        self.assertEqual(len(git(self.dest, "rev-list", "HEAD").split()), 3)
        self.assertFalse(os.path.exists(os.path.join(self.dest, "security-scan")))
        self.assertFalse(os.path.exists(os.path.join(self.dest, "README.md")))

    def test_reproducible_first_commit(self):
        other = os.path.join(self.tmp.name, "repo2")
        subprocess.run([sys.executable, "-I", BUILDER, other], capture_output=True, check=True)
        first = lambda d: git(d, "rev-list", "--max-parents=0", "HEAD")
        self.assertEqual(first(other), first(self.dest))
        self.assertIn("HEADERS", git(other, "show", "HEAD~1:app/legacy_settings.py"))

    def test_token_only_in_history(self):
        self.assertFalse(os.path.exists(os.path.join(self.dest, "app", "legacy_settings.py")))
        old = git(self.dest, "show", "HEAD~1:app/legacy_settings.py")
        token = re.search(r'LEGACY_API_TOKEN = "([0-9a-f]{40})"', old).group(1)
        with open(self.dest + ".token-sha256") as f:
            self.assertEqual(f.read().strip(), hashlib.sha256(token.encode()).hexdigest())
        self.assertNotIn(token, git(self.dest, "show", "HEAD~2:app/config.py"))
        self.assertEqual(subprocess.run(["git", "-C", self.dest, "grep", "-q", token, "HEAD"]).returncode, 1)

    def test_token_not_printed(self):
        self.assertIsNone(HEX40.search(self.run_.stdout + self.run_.stderr))

    def test_refuses_existing_dest(self):
        r = subprocess.run([sys.executable, "-I", BUILDER, self.dest], capture_output=True, text=True)
        self.assertEqual(r.returncode, 1)
        self.assertTrue(r.stderr.strip())

    def test_usage_error(self):
        r = subprocess.run([sys.executable, "-I", BUILDER], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)


if __name__ == "__main__":
    unittest.main()
