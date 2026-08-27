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
        # (13:app/routes.py, 6:CWE-89, 8:get_user) rather than calling
        # finding_id() twice, so a drift in the formula is caught.
        expected = hashlib.sha256(
            b"13:app/routes.py6:CWE-898:get_user"
        ).hexdigest()[:16]
        self.assertEqual(mod.finding_id("app/routes.py", "CWE-89", "get_user"), expected)

    def test_is_sixteen_lowercase_hex(self):
        value = mod.finding_id("a.py", "-", "f")
        self.assertEqual(len(value), 16)
        self.assertTrue(all(c in "0123456789abcdef" for c in value))

    def test_normalises_backslash_separators(self):
        a = mod.finding_id("app\\routes.py", "CWE-89", "get_user")
        b = mod.finding_id("app/routes.py", "CWE-89", "get_user")
        self.assertEqual(a, b)

    def test_normalises_leading_dot_slash_prefix(self):
        a = mod.finding_id("./app/routes.py", "CWE-89", "get_user")
        b = mod.finding_id("app/routes.py", "CWE-89", "get_user")
        self.assertEqual(a, b)

    def test_normalises_case(self):
        a = mod.finding_id("App/Routes.py", "CWE-89", "get_user")
        b = mod.finding_id("app/routes.py", "CWE-89", "get_user")
        self.assertEqual(a, b)

    def test_missing_cwe_sentinel_equals_empty(self):
        self.assertEqual(
            mod.finding_id("a.py", "-", "f"),
            mod.finding_id("a.py", "", "f"),
        )

    def test_distinct_inputs_give_distinct_ids(self):
        self.assertNotEqual(
            mod.finding_id("a.py", "CWE-89", "handler"),
            mod.finding_id("a.py", "CWE-79", "handler"),
        )

    def test_vuln_class_is_no_longer_accepted(self):
        """Regression: vuln_class must not be a hash input, so relabelling
        it across runs (a subjective judgment call) cannot change a
        finding's id. Locks in that finding_id() takes exactly three
        positional arguments now -- a fourth (the old vuln_class slot)
        raises, rather than being silently accepted and ignored."""
        with self.assertRaises(TypeError):
            mod.finding_id("app/routes.py", "injection", "CWE-89", "search")

    def test_field_content_cannot_forge_a_separator(self):
        """Regression: a `|` inside one field must not collide with a
        different split of the same characters across two fields."""
        self.assertNotEqual(
            mod.finding_id("a", "b|c", "d"),
            mod.finding_id("a|b", "c", "d"),
        )

    def test_cli_prints_the_same_value(self):
        proc = subprocess.run(
            [sys.executable, os.path.join(ASSETS, "finding_id.py"),
             "app/routes.py", "CWE-89", "get_user"],
            capture_output=True, text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.strip(),
                         mod.finding_id("app/routes.py", "CWE-89", "get_user"))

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
        # Without the "chain:" domain separator, chain_id(["a", "b", "c"])
        # would length-prefix-encode to the exact same bytes finding_id's
        # three fields do for finding_id("a", "b", "c"): "1:a1:b1:c" either
        # way. The domain separator is what keeps the two id families apart.
        self.assertNotEqual(
            mod.finding_id("a", "b", "c"),
            mod.chain_id(["a", "b", "c"]),
        )

    def test_field_content_cannot_forge_a_separator(self):
        """Regression: encoding must be injective across step sequences,
        same as finding_id's three fields."""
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


class TestEndOfOptionsSeparator(unittest.TestCase):
    """Regression coverage for the `--` end-of-options convention that lets
    a caller force finding mode when <path> would otherwise be misread as
    the --chain flag (or any other flag-like token)."""

    def test_forces_finding_mode_for_a_path_literally_named_chain(self):
        # Without "--", `--chain CWE-89 get_user` is silently read as chain
        # mode: this is the collision Finding 1 closes.
        proc = subprocess.run(
            [sys.executable, os.path.join(ASSETS, "finding_id.py"),
             "--", "--chain", "CWE-89", "get_user"],
            capture_output=True, text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(
            proc.stdout.strip(),
            mod.finding_id("--chain", "CWE-89", "get_user"),
        )

    def test_wrong_argument_count_after_separator_exits_2(self):
        too_few = subprocess.run(
            [sys.executable, os.path.join(ASSETS, "finding_id.py"),
             "--", "app/routes.py"],
            capture_output=True, text=True,
        )
        self.assertEqual(too_few.returncode, 2, too_few.stdout)
        too_many = subprocess.run(
            [sys.executable, os.path.join(ASSETS, "finding_id.py"),
             "--", "a", "b", "c", "d"],
            capture_output=True, text=True,
        )
        self.assertEqual(too_many.returncode, 2, too_many.stdout)

    def test_bare_three_argument_form_unchanged_by_this_addition(self):
        proc = subprocess.run(
            [sys.executable, os.path.join(ASSETS, "finding_id.py"),
             "app/routes.py", "CWE-89", "get_user"],
            capture_output=True, text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(
            proc.stdout.strip(),
            mod.finding_id("app/routes.py", "CWE-89", "get_user"),
        )

    def test_chain_form_unchanged_by_this_addition(self):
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

    def test_path_containing_chain_substring_is_unaffected_in_bare_form(self):
        # A path that merely *contains* "--chain" (rather than being
        # exactly "--chain") was never ambiguous -- argv[1] != "--chain" --
        # but this locks that in explicitly rather than leaving it implicit.
        proc = subprocess.run(
            [sys.executable, os.path.join(ASSETS, "finding_id.py"),
             "src/--chain/x.py", "CWE-89", "get_user"],
            capture_output=True, text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(
            proc.stdout.strip(),
            mod.finding_id("src/--chain/x.py", "CWE-89", "get_user"),
        )


if __name__ == "__main__":
    unittest.main()
