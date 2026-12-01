#!/usr/bin/env python3
"""Test suite for assets/redact.py."""
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ASSETS = os.path.join(os.path.dirname(HERE), "skills", "security-scan", "assets")
sys.path.insert(0, ASSETS)

import redact as mod  # noqa: E402

GH = "ghp_" + "x1y2z3w4v5u6t7s8r9q0p1o2n3m4l5k6j7i8"
AUTH_CODE = [
    'password = form["password"]',
    'token = request.headers.get("Authorization")',
    "if user.password == hash(pw):",
    "if password != confirm:",
    "if len(password) >= 8:",
    "api_key = settings.API_KEY",
    "const token = req.headers.authorization;",
    "password = salt + pw",
    "token = await fetch_token()",
    "secret: ${{ secrets.DEPLOY_KEY }}",
    "auth_token = header.split()[1]",
]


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

    def test_mask_record_skips_structural_fields(self):
        rec = {"sink_ref": "app/secrets.py:42", "d": ["API_KEY = \"sk_live_abcdef123456\""]}
        self.assertEqual(mod.mask_record(rec), ({"sink_ref": "app/secrets.py:42", "d": ['API_KEY = "[REDACTED]"']}, 1))

    def test_prose_untouched(self):
        text = "The parser reads a file and returns a list."
        self.assertEqual(mod.mask_credentials(text), (text, 0))

    def test_pem_keeps_opening_line_only(self):
        pem = "-----BEGIN RSA PRIVATE KEY-----\nAAAA\nBBBB\n-----END RSA PRIVATE KEY-----\nafter"
        self.assertEqual(mod.mask_credentials(pem),
                         ("-----BEGIN RSA PRIVATE KEY-----\nafter", 1))

    def test_pem_idempotent(self):
        pem = "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\nthe key was loaded.\n"
        masked, n = mod.mask_credentials(pem)
        self.assertEqual(n, 1)
        self.assertEqual(mod.mask_credentials(masked), (masked, 0))
        self.assertFalse(mod.looks_unredacted(masked))

    def test_truncated_pem_masked(self):
        body1, body2 = "MIIEowIBAAKCAQEA" + "x" * 20, "Zm9vYmFyYmF6" + "y" * 10
        pem = "-----BEGIN RSA PRIVATE KEY-----\n%s\n%s\n" % (body1, body2)
        masked, n = mod.mask_credentials(pem)
        self.assertEqual((masked, n), ("-----BEGIN RSA PRIVATE KEY-----\n", 1))
        self.assertTrue(mod.looks_unredacted(pem))
        self.assertFalse(mod.looks_unredacted(masked))

    def test_complete_then_truncated_pem(self):
        b = "MIIEowIBAAKCAQEA" + "z" * 20
        head = "-----BEGIN PRIVATE KEY-----\n"
        pem = head + b + "\n-----END PRIVATE KEY-----\nmid\n" + head + b + "\n"
        masked, n = mod.mask_credentials(pem)
        self.assertEqual((masked, n), (head + "mid\n" + head, 2))

    def test_truncated_pem_short_body(self):
        head = "-----BEGIN RSA PRIVATE KEY-----\n"
        pem = head + "AAAA\nBBBB\n"
        self.assertEqual(mod.mask_credentials(pem), (head, 1))
        self.assertTrue(mod.looks_unredacted(pem))

    def test_encrypted_pem_with_headers(self):
        head = "-----BEGIN RSA PRIVATE KEY-----\n"
        pem = (head + "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,ABCDEF\n\nQUJDREVGR0hJSktM\nTU5PUA==\n"
               "-----END RSA PRIVATE KEY-----\nafter\n")
        self.assertEqual(mod.mask_credentials(pem), (head + "after\n", 1))

    def test_encrypted_pem_truncated(self):
        head = "-----BEGIN RSA PRIVATE KEY-----\n"
        pem = head + "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,ABCDEF\n\nQUJDREVGR0hJSktM\n"
        self.assertEqual(mod.mask_credentials(pem), (head, 1))

    def test_citation_then_prose_kept(self):
        text = "-----BEGIN RSA PRIVATE KEY-----\nThe key above is loaded at start."
        self.assertEqual(mod.mask_credentials(text), (text, 0))

    def test_citation_then_blank_then_prose_unchanged(self):
        text = "-----BEGIN RSA PRIVATE KEY-----\n\nthe next para"
        self.assertEqual(mod.mask_credentials(text), (text, 0))
        self.assertFalse(mod.looks_unredacted(text))

    def test_citation_then_headers_only_unchanged(self):
        text = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\nmore prose here"
        self.assertEqual(mod.mask_credentials(text), (text, 0))

    def test_truncated_body_then_blank_keeps_blank(self):
        head = "-----BEGIN RSA PRIVATE KEY-----\n"
        masked, n = mod.mask_credentials(head + "AAAA\nBBBB\n\nNext paragraph")
        self.assertEqual((masked, n), (head + "\nNext paragraph", 1))
        self.assertEqual(mod.mask_credentials(masked), (masked, 0))

    def test_idempotent_and_looks_unredacted(self):
        masked, _ = mod.mask_credentials('password = "hunter22"')
        self.assertEqual(mod.mask_credentials(masked), (masked, 0))
        self.assertTrue(mod.looks_unredacted('password = "hunter22"'))
        self.assertFalse(mod.looks_unredacted(masked))

    def test_code_expressions_never_masked(self):
        for line in AUTH_CODE:
            with self.subTest(line=line):
                self.assertEqual(mod.mask_credentials(line), (line, 0))

    def test_single_bare_token_still_masked(self):
        for line, want in (("PASSWORD=hunter2hunter2", "PASSWORD=[REDACTED]"),
                           ("password: hunter2hunter2 # dev only", "password: [REDACTED]"),
                           ("self.token = tok", "self.token = [REDACTED]"),
                           ("DB_PASSWORD=hunter22 in .env", "DB_PASSWORD=[REDACTED]")):
            with self.subTest(line=line):
                self.assertEqual(mod.mask_credentials(line), (want, 1))

    def test_comparison_masks_only_a_literal(self):
        self.assertEqual(mod.mask_credentials('if password == "hunter22":'), ('if password == "[REDACTED]":', 1))
        self.assertEqual(mod.mask_credentials("if password == other:"), ("if password == other:", 0))

    def test_shared_token_rule(self):
        import check_snippets_match_source as chk
        self.assertIs(chk.UNQUOTED_TOKEN, mod.UNQUOTED_TOKEN)

    def test_auth_lines_pass_the_snippet_check(self):
        import tempfile
        import check_snippets_match_source as chk
        src = "\n".join(AUTH_CODE + ["PASSWORD=hunter2hunter2", "token: hunter2hunter2 # dev"]) + "\n"
        with tempfile.TemporaryDirectory() as root:
            with open(os.path.join(root, "auth.py"), "w", encoding="utf-8", newline="\n") as fh:
                fh.write(src)
            n = len(src.splitlines())
            f = {"id": "x", "file": "auth.py", "line_start": 1, "line_end": n, "code_snippet": src,
                 "source_ref": "auth.py:1", "sink_ref": "auth.py:%d" % n}
            masked, count = mod.mask_record(f)
            self.assertEqual(count, 2)
            self.assertNotIn("hunter2hunter2", json.dumps(masked))
            problems = []
            chk.check_finding(masked, root, problems)
            self.assertEqual(problems, [])

    def test_escaped_quote_literal(self):
        line = '"evidence": "API_KEY = \\"hunter22\\" in config"'
        self.assertEqual(mod.mask_credentials(line), ('"evidence": "API_KEY = \\"[REDACTED]\\" in config"', 1))

    def test_json_escaped_pem(self):
        body = "MIIEowIBAAKCAQEA" + "q" * 20
        line = '{"key": "-----BEGIN RSA PRIVATE KEY-----\\n%s\\nZm9v\\n-----END RSA PRIVATE KEY-----\\n", "n": 1}' % body
        masked, n = mod.mask_credentials(line + "\nnext line\n")
        self.assertNotIn(body, masked)
        self.assertEqual(masked, '{"key": "-----BEGIN RSA PRIVATE KEY-----\\n", "n": 1}\nnext line\n')
        self.assertEqual((n, mod.mask_credentials(masked)), (1, (masked, 0)))
        truncated = '"k": "-----BEGIN PRIVATE KEY-----\\n%s\\nabc", "n": 1' % body
        self.assertEqual(mod.mask_credentials(truncated), ('"k": "-----BEGIN PRIVATE KEY-----", "n": 1', 1))

    def test_structural_lists_and_corrections_kept(self):
        rec = {"file_refs": ["app/secrets.py:12-20"], "description": "d",
               "verification": {"corrections": [
                   {"field": "sink_ref", "was": "app/secrets.py:4", "now": "app/secrets.py:9", "stage": "s10"},
                   {"field": "description", "was": "token: hunter22", "now": "ok", "stage": "s10"}]}}
        out, n = mod.mask_record(rec)
        self.assertEqual(out["file_refs"], ["app/secrets.py:12-20"])
        fixes = out["verification"]["corrections"]
        self.assertEqual((fixes[0]["was"], fixes[0]["now"]), ("app/secrets.py:4", "app/secrets.py:9"))
        self.assertEqual((fixes[1]["was"], n), ("token: [REDACTED]", 1))

    def test_raw_fields_still_lose_credential_shapes(self):
        rec = {"sink_ref": "app/x.py:%s" % GH, "also_seen_at": ["a.py:1", GH], "file": "a.py"}
        out, n = mod.mask_record(rec)
        self.assertEqual((out, n), ({"sink_ref": "app/x.py:[REDACTED]", "also_seen_at": ["a.py:1", "[REDACTED]"],
                                     "file": "a.py"}, 2))


if __name__ == "__main__":
    unittest.main()
