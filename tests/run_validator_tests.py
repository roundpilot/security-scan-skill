#!/usr/bin/env python3
"""Test suite for assets/validate_findings.py."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
VALIDATOR = os.path.join(ROOT, "skills", "security-scan", "assets", "validate_findings.py")
VALID = os.path.join(HERE, "fixtures", "valid.json")


def load_valid():
    with open(VALID, encoding="utf-8") as fh:
        return json.load(fh)


def validate_path(path):
    proc = subprocess.run(
        [sys.executable, VALIDATOR, path], capture_output=True, text=True
    )
    return proc.returncode, proc.stdout + proc.stderr


def validate_doc(doc):
    fd, path = tempfile.mkstemp(suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(doc, fh)
        return validate_path(path)
    finally:
        os.unlink(path)


class TestHappyPath(unittest.TestCase):
    def test_canonical_fixture_is_valid(self):
        code, out = validate_path(VALID)
        self.assertEqual(code, 0, out)
        self.assertIn("OK", out)


class TestSchemaChecks(unittest.TestCase):
    def test_unknown_vuln_class_rejected(self):
        doc = load_valid()
        doc["findings"][0]["vuln_class"] = "sql-injection"
        code, out = validate_doc(doc)
        self.assertEqual(code, 1, out)
        self.assertIn("not in", out)


if __name__ == "__main__":
    unittest.main()
