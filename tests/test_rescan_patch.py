#!/usr/bin/env python3
"""Test that fixtures/rescan/fix-two.patch applies to a built fixture repo."""
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
BUILDER = os.path.join(HERE, "fixtures", "build_fixture_repo.py")
PATCH = os.path.join(HERE, "fixtures", "rescan", "fix-two.patch")


def git(dest, *args, check=True):
    return subprocess.run(["git", "-C", dest, "-c", "core.autocrlf=false"] + list(args),
                          capture_output=True, text=True, check=check)


class PatchTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.dest = os.path.join(cls.tmp.name, "repo")
        subprocess.run([sys.executable, "-I", BUILDER, cls.dest], capture_output=True, check=True)
        cls.check = git(cls.dest, "apply", "--check", PATCH, check=False)
        cls.apply = git(cls.dest, "apply", PATCH, check=False)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def routes(self):
        with open(os.path.join(self.dest, "app", "routes.py"), newline="") as f:
            return f.read()

    def test_applies(self):
        self.assertEqual(self.check.returncode, 0, self.check.stderr)
        self.assertEqual(self.apply.returncode, 0, self.apply.stderr)

    def test_sql_is_parameterised(self):
        self.assertNotIn("LIKE '%{query}%'", self.routes())
        self.assertIn('LIKE ?", (f"%{query}%",)', self.routes())

    def test_redirect_is_guarded(self):
        self.assertIn('startswith("/")', self.routes())
        self.assertNotIn('return redirect(request.args.get("next"', self.routes())

    def test_redirect_guard_is_bypassable(self):
        lines = self.routes().splitlines()
        at = next(i for i, line in enumerate(lines) if "if not target.startswith" in line)
        guard = textwrap.dedent("\n".join(lines[at:at + 2]))
        for given, kept in (("//evil.example/x", "//evil.example/x"), ("https://evil.example", "/"), ("/ok", "/ok")):
            scope = {"target": given}
            exec(guard, {}, scope)  # the fixture's own two-line guard, no request needed
            self.assertEqual(scope["target"], kept, given)

    def test_only_routes_changed(self):
        stat = git(self.dest, "diff", "--name-only").stdout.split()
        self.assertEqual(stat, ["app/routes.py"])

    def test_patch_is_lf(self):
        with open(PATCH, "rb") as f:
            self.assertNotIn(b"\r", f.read())


if __name__ == "__main__":
    unittest.main()
