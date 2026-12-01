#!/usr/bin/env python3
"""Test suite for assets/redact.py."""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ASSETS = os.path.join(os.path.dirname(HERE), "skills", "security-scan", "assets")
sys.path.insert(0, ASSETS)

import redact as mod  # noqa: E402

GH = "ghp_" + "x1y2z3w4v5u6t7s8r9q0p1o2n3m4l5k6j7i8"


class RedactTests(unittest.TestCase):
    def test_quoted_literal(self):
        self.assertEqual(mod.mask_credentials('API_KEY = "sk_live_abcdef123456"'),
                         ('API_KEY = "[REDACTED]"', 1))

    def test_unquoted_value_rest_of_line(self):
        self.assertEqual(mod.mask_credentials("token: " + GH), ("token: [REDACTED]", 1))
        self.assertEqual(mod.mask_credentials("DB_PASSWORD=abc def"), ("DB_PASSWORD=[REDACTED]", 1))

    def test_token_shape_in_literal_without_key(self):
        self.assertEqual(mod.mask_credentials('x = "%s"' % GH), ('x = "[REDACTED]"', 1))

    def test_url_password_whole_literal(self):
        self.assertEqual(mod.mask_credentials('URL = "postgres://u:pw1@h/db"'),
                         ('URL = "[REDACTED]"', 1))

    def test_prose_untouched(self):
        text = "The parser reads a file and returns a list."
        self.assertEqual(mod.mask_credentials(text), (text, 0))

    def test_pem_keeps_opening_line_only(self):
        pem = "-----BEGIN RSA PRIVATE KEY-----\nAAAA\nBBBB\n-----END RSA PRIVATE KEY-----\nafter"
        self.assertEqual(mod.mask_credentials(pem),
                         ("-----BEGIN RSA PRIVATE KEY-----\nafter", 1))

    def test_pem_idempotent(self):
        pem = "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\nafter\n"
        masked, n = mod.mask_credentials(pem)
        self.assertEqual(n, 1)
        self.assertEqual(mod.mask_credentials(masked), (masked, 0))
        self.assertFalse(mod.looks_unredacted(masked))

    def test_idempotent_and_looks_unredacted(self):
        masked, _ = mod.mask_credentials('password = "hunter22"')
        self.assertEqual(mod.mask_credentials(masked), (masked, 0))
        self.assertTrue(mod.looks_unredacted('password = "hunter22"'))
        self.assertFalse(mod.looks_unredacted(masked))


if __name__ == "__main__":
    unittest.main()
