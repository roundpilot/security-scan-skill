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
        # Independently reconstructs the length-prefixed encoding by hand
        # (13:app/routes.py, 9:injection, 6:CWE-89, 8:get_user) rather than
        # calling finding_id() twice, so a drift in the formula is caught.
        expected = hashlib.sha256(
            b"13:app/routes.py9:injection6:CWE-898:get_user"
        ).hexdigest()[:16]
        self.assertEqual(mod.finding_id("app/routes.py", "injection", "CWE-89", "get_user"), expected)

    def test_is_sixteen_lowercase_hex(self):
        value = mod.finding_id("a.py", "logic-flaw", "-", "f")
        self.assertEqual(len(value), 16)
        self.assertTrue(all(c in "0123456789abcdef" for c in value))

    def test_normalises_backslash_separators(self):
        a = mod.finding_id("app\\routes.py", "injection", "CWE-89", "get_user")
        b = mod.finding_id("app/routes.py", "injection", "CWE-89", "get_user")
        self.assertEqual(a, b)

    def test_normalises_leading_dot_slash_prefix(self):
        a = mod.finding_id("./app/routes.py", "injection", "CWE-89", "get_user")
        b = mod.finding_id("app/routes.py", "injection", "CWE-89", "get_user")
        self.assertEqual(a, b)

    def test_normalises_case(self):
        a = mod.finding_id("App/Routes.py", "injection", "CWE-89", "get_user")
        b = mod.finding_id("app/routes.py", "injection", "CWE-89", "get_user")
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

    def test_field_content_cannot_forge_a_separator(self):
        """Regression: a `|` inside one field must not collide with a
        different split of the same characters across two fields."""
        self.assertNotEqual(
            mod.finding_id("a", "b|c", "-", "d"),
            mod.finding_id("a|b", "c", "-", "d"),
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

    def test_cli_exits_2_on_wrong_argument_count(self):
        proc = subprocess.run(
            [sys.executable, os.path.join(ASSETS, "finding_id.py"), "app/routes.py"],
            capture_output=True, text=True,
        )
        self.assertEqual(proc.returncode, 2, proc.stdout)


class TestChainId(unittest.TestCase):
    def test_is_sixteen_lowercase_hex(self):
        value = mod.chain_id(["aaaa1111bbbb2222", "cccc3333dddd4444"])
        self.assertEqual(len(value), 16)
        self.assertTrue(all(c in "0123456789abcdef" for c in value))

    def test_is_deterministic(self):
        steps = ["aaaa1111bbbb2222", "cccc3333dddd4444"]
        self.assertEqual(mod.chain_id(steps), mod.chain_id(list(steps)))

    def test_order_is_significant(self):
        self.assertNotEqual(
            mod.chain_id(["aaaa1111bbbb2222", "cccc3333dddd4444"]),
            mod.chain_id(["cccc3333dddd4444", "aaaa1111bbbb2222"]),
        )

    def test_different_step_set_gives_different_id(self):
        self.assertNotEqual(
            mod.chain_id(["aaaa1111bbbb2222", "cccc3333dddd4444"]),
            mod.chain_id(["aaaa1111bbbb2222", "eeee5555ffff6666"]),
        )

    def test_does_not_collide_with_a_finding_id_of_the_same_encoding(self):
        # Without the "chain:" domain separator, chain_id(["a", "b", "c", "d"])
        # would length-prefix-encode to the exact same bytes finding_id's four
        # fields do for finding_id("a", "b", "c", "d"): "1:a1:b1:c1:d" either
        # way. The domain separator is what keeps the two id families apart.
        self.assertNotEqual(
            mod.finding_id("a", "b", "c", "d"),
            mod.chain_id(["a", "b", "c", "d"]),
        )

    def test_field_content_cannot_forge_a_separator(self):
        """Regression: encoding must be injective across step sequences,
        same as finding_id's four fields."""
        self.assertNotEqual(
            mod.chain_id(["a|b", "c"]),
            mod.chain_id(["a", "b|c"]),
        )

    def test_cli_chain_mode_matches_the_library_function(self):
        proc = subprocess.run(
            [sys.executable, os.path.join(ASSETS, "finding_id.py"),
             "--chain", "aaaa1111bbbb2222", "cccc3333dddd4444"],
            capture_output=True, text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(
            proc.stdout.strip(),
            mod.chain_id(["aaaa1111bbbb2222", "cccc3333dddd4444"]),
        )


if __name__ == "__main__":
    unittest.main()
