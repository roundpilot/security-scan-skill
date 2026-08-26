#!/usr/bin/env python3
"""Test suite for assets/finding_id.py."""
import hashlib
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
ASSETS = os.path.join(ROOT, "skills", "security-scan", "assets")
sys.path.insert(0, ASSETS)

import finding_id as mod  # noqa: E402


class TestFindingId(unittest.TestCase):
    def test_matches_documented_derivation(self):
        expected = hashlib.sha256(
            b"app/routes.py|injection|CWE-89|get_user"
        ).hexdigest()[:16]
        self.assertEqual(mod.finding_id("app/routes.py", "injection", "CWE-89", "get_user"), expected)

    def test_is_sixteen_lowercase_hex(self):
        value = mod.finding_id("a.py", "logic-flaw", "-", "f")
        self.assertEqual(len(value), 16)
        self.assertTrue(all(c in "0123456789abcdef" for c in value))

    def test_normalises_separators_case_and_prefix(self):
        a = mod.finding_id("App\\Routes.py", "injection", "CWE-89", "get_user")
        b = mod.finding_id("./app/routes.py", "injection", "CWE-89", "get_user")
        self.assertEqual(a, b)

    def test_missing_cwe_sentinel_equals_empty(self):
        self.assertEqual(
            mod.finding_id("a.py", "logic-flaw", "-", "f"),
            mod.finding_id("a.py", "logic-flaw", "", "f"),
        )

    def test_distinct_inputs_give_distinct_ids(self):
        self.assertNotEqual(
            mod.finding_id("a.py", "injection", "CWE-89", "handler"),
            mod.finding_id("a.py", "injection", "CWE-79", "handler"),
        )

    def test_cli_prints_the_same_value(self):
        proc = subprocess.run(
            [sys.executable, os.path.join(ASSETS, "finding_id.py"),
             "app/routes.py", "injection", "CWE-89", "get_user"],
            capture_output=True, text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.strip(),
                         mod.finding_id("app/routes.py", "injection", "CWE-89", "get_user"))


if __name__ == "__main__":
    unittest.main()
