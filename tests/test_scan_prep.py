#!/usr/bin/env python3
"""Test suite for assets/scan_prep.py."""
import base64
import hashlib
import json
import os
import secrets
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ASSETS = os.path.join(os.path.dirname(HERE), "skills", "security-scan", "assets")
sys.path.insert(0, ASSETS)

import file_hash  # noqa: E402
import scan_prep as mod  # noqa: E402
import validate_findings  # noqa: E402
from finding_id import finding_id  # noqa: E402

CLI = os.path.join(ASSETS, "scan_prep.py")
VALID = os.path.join(HERE, "fixtures", "valid-1.2.json")
LENSES = ("crypto", "deserialization", "iac", "memory-safety", "batch-etl", "ai-llm")
IDENT = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"]


def _git(root, *args):
    subprocess.run(["git", "-C", root] + list(args), check=True, capture_output=True)


def _write(root, name, data):
    full = os.path.join(root, name)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "wb") as fh:
        fh.write(data)


def _repo(files, gitignore=None):
    tmp = tempfile.TemporaryDirectory()
    _git(tmp.name, "init", "-q")
    for name, data in files.items():
        _write(tmp.name, name, data)
    if gitignore is not None:
        _write(tmp.name, ".gitignore", gitignore)
    _git(tmp.name, "add", "-A")
    _git(tmp.name, *IDENT, "commit", "-q", "-m", "x")
    return tmp


def _commit(root, msg="x"):
    _git(root, "add", "-A")
    _git(root, *IDENT, "commit", "-q", "-m", msg)


def _git_out(root, *args):
    return subprocess.run(["git", "-C", root] + list(args), capture_output=True, text=True).stdout.strip()


def _gc(root):
    _git(root, "reflog", "expire", "--expire=now", "--all")
    _git(root, "gc", "-q", "--prune=now")


def _h8(value):
    return hashlib.sha256(value.encode()).hexdigest()[:8]


def _paths(doc):
    return [f["path"] for f in doc["files"]]


def _prior(**kw):
    """A schema-valid history-only finding from valid-1.2.json, kw applied (None drops a field), id recomputed."""
    with open(VALID, encoding="utf-8") as fh:
        f = dict(json.load(fh)["findings"][1])
    f.update(kw)
    f = {k: v for k, v in f.items() if v is not None}
    f["id"] = finding_id(f["file"], f["cwe"], f["sink_symbol"])
    with open(os.path.join(ASSETS, "findings.schema.json"), encoding="utf-8") as fh:
        item = json.load(fh)["properties"]["findings"]["items"]
    errs = []
    validate_findings.walk(f, item, "", errs)
    assert not errs, errs
    return f


class ScanPrepTests(unittest.TestCase):
    def _tmp(self, files, gitignore=None):
        tmp = _repo(files, gitignore)
        self.addCleanup(tmp.cleanup)
        return tmp.name

    def test_git_scope_skips_ignored(self):
        root = self._tmp({"a.py": b"x = 1\n"}, b".env\n")
        _write(root, ".env", b"K=v\n")
        doc = mod.build(root)
        self.assertIn("a.py", _paths(doc))
        self.assertNotIn(".env", _paths(doc))
        self.assertTrue(doc["git"])
        self.assertEqual(len(doc["commit"]), 40)

    def test_dirty_ignores_security_scan_dir(self):
        root = self._tmp({"a.py": b"x\n"}, b"")
        self.assertFalse(mod.build(root)["dirty"])
        _write(root, "security-scan/out.json", b"{}")
        self.assertFalse(mod.build(root)["dirty"])
        _write(root, "new.py", b"x\n")
        self.assertTrue(mod.build(root)["dirty"])

    def test_lockfiles_listed_not_scoped(self):
        root = self._tmp({"a.py": b"x\n", "package-lock.json": b"{}", "sub/go.sum": b"h\n"})
        doc = mod.build(root)
        self.assertEqual(sorted(doc["lockfiles"]), ["package-lock.json", "sub/go.sum"])
        self.assertEqual(_paths(doc), ["a.py"])

    def test_min_bundles_excluded(self):
        root = self._tmp({"a.py": b"x\n", "dist/app.min.js": b"1", "b.bundle.js": b"1", "c.min.css": b"1"})
        doc = mod.build(root)
        self.assertEqual(sorted(doc["excluded_bundles"]), ["b.bundle.js", "c.min.css", "dist/app.min.js"])
        self.assertEqual(_paths(doc), ["a.py"])

    def test_classes(self):
        root = self._tmp({"app/x.py": b"a\nb\n", "tests/t.py": b"t\n", "README.md": b"# r",
                          "a.css": b"a{}", ".github/workflows/ci.yml": b"on: push\n",
                          "logo.png": b"\x89PNG\x00\x01\x02", "run.sh": b"echo\n",
                          "c.json": b"{}", "t.html": b"<p>"})
        by = {f["path"]: f for f in mod.build(root)["files"]}
        want = {"app/x.py": "code", "tests/t.py": "test", "README.md": "doc", "a.css": "stylesheet",
                ".github/workflows/ci.yml": "ci-iac", "logo.png": "binary", "run.sh": "script",
                "c.json": "config", "t.html": "template"}
        for d in ("fixture", "fixtures", "mock", "mocks", "__mocks__", "example", "examples"):
            self.assertEqual(mod.classify(d + "/x.py", b"x"), "test", d)
            self.assertEqual(mod.classify("src/%s/deep/x.js" % d, b"x"), "test", d)
        self.assertEqual({p: by[p]["class"] for p in want}, want)
        self.assertEqual(by["logo.png"]["lines"], 0)
        self.assertEqual(by["app/x.py"]["lines"], 2)
        self.assertEqual(by["README.md"]["lines"], 1)

    def test_non_utf8_file_hashed(self):
        data = b"caf\xe9 = 1\r\n"
        root = self._tmp({"latin.py": data})
        f = mod.build(root)["files"][0]
        self.assertEqual(f["sha256"], file_hash.normalised_sha256(data))
        self.assertEqual(f["class"], "code")

    def test_not_git(self):
        with tempfile.TemporaryDirectory() as tmp:
            _write(tmp, "a.py", b"x\n")
            _write(tmp, "sub/b.js", b"y\n")
            doc = mod.build(tmp)
        self.assertFalse(doc["git"])
        self.assertIsNone(doc["commit"])
        self.assertTrue(doc["dirty"])
        self.assertEqual(sorted(_paths(doc)), ["a.py", "sub/b.js"])
        self.assertEqual((doc["history_leads"], doc["ignored_tracked"]), ([], []))
        self.assertEqual(sorted(doc["lens_starts"]), sorted(LENSES))
        self.assertFalse(any(doc["lens_starts"].values()))

    def test_ignored_tracked_listed(self):
        root = self._tmp({"a.py": b"x\n", "secret.txt": b"s\n"})
        _write(root, ".gitignore", b"secret.txt\n")
        doc = mod.build(root)
        self.assertEqual(doc["ignored_tracked"], ["secret.txt"])
        self.assertIn("secret.txt", _paths(doc))

    def test_subfolder_of_repo(self):
        root = self._tmp({"pkg/app.py": b"x\n", "pkg/.env": b"K=v\n", "outside.py": b"y\n"}, b"pkg/.env\n")
        pkg = os.path.join(root, "pkg")
        doc = mod.build(pkg)
        self.assertTrue(doc["git"])
        self.assertEqual(len(doc["commit"]), 40)
        self.assertEqual(_paths(doc), ["app.py"])
        self.assertFalse(doc["dirty"])
        _write(root, "pkg/security-scan/o.json", b"{}")
        self.assertFalse(mod.build(pkg)["dirty"])
        _write(root, "outside2.py", b"z\n")
        self.assertFalse(mod.build(pkg)["dirty"])
        _write(root, "pkg/new.py", b"z\n")
        self.assertTrue(mod.build(pkg)["dirty"])

    def test_output_dir_not_scoped(self):
        root = self._tmp({"a.py": b"x\n", "pkg/b.py": b"y\n", "pkg/security-scan/old.md": b"r\n"})
        _write(root, "security-scan/findings.json", b"{}")  # untracked, not ignored
        self.assertEqual(_paths(mod.build(root)), ["a.py", "pkg/b.py", "pkg/security-scan/old.md"])
        self.assertEqual(_paths(mod.build(os.path.join(root, "pkg"))), ["b.py"])  # tracked, the subfolder's own
        with tempfile.TemporaryDirectory() as tmp:
            _write(tmp, "a.py", b"x\n")
            _write(tmp, "security-scan/findings.json", b"{}")
            _write(tmp, "sub/security-scan/x.py", b"y\n")
            self.assertEqual(_paths(mod.build(tmp)), ["a.py", "sub/security-scan/x.py"])

    @unittest.skipUnless(hasattr(os, "symlink"), "no symlinks")
    def test_symlink_outside_target_skipped(self):
        root = self._tmp({"a.py": b"x\n"})
        with tempfile.TemporaryDirectory() as other:
            _write(other, "secret.txt", b"s\n")
            try:
                os.symlink(os.path.join(other, "secret.txt"), os.path.join(root, "link.txt"))
            except OSError:
                self.skipTest("cannot create symlinks")
            doc = mod.build(root)
        self.assertEqual(doc["skipped_links"], ["link.txt"])
        self.assertNotIn("link.txt", _paths(doc))

    def test_unreadable_file_listed(self):
        root = self._tmp({"a.py": b"x\n", "b.py": b"y\n"})
        real = mod._read

        def fake(full):
            if full.endswith("b.py"):
                raise PermissionError("denied")
            return real(full)
        with mock.patch.object(mod, "_read", fake):
            doc = mod.build(root)
        self.assertEqual(doc["unreadable"], ["b.py"])
        self.assertEqual(_paths(doc), ["a.py"])

    def test_dangerous_config_exits_3(self):
        root = self._tmp({"a.py": b"x\n"})
        _git(root, "config", "core.fsmonitor", "x")
        with tempfile.TemporaryDirectory() as out:
            r = subprocess.run([sys.executable, "-I", CLI, root, "--out", out],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 3)
            self.assertEqual(r.stdout.strip(), "local core.fsmonitor")
            self.assertFalse(os.path.exists(os.path.join(out, "scan-prep.json")))

    def test_hook_and_filter_keys_are_dangerous(self):
        for key, value in (("hook.pre-commit.command", "x"), ("filter.lfs.clean", "cat"), ("filter.x.smudge", "cat")):
            with self.subTest(key=key):
                root = self._tmp({"a.py": b"x\n"})
                _git(root, "config", key, value)
                self.assertEqual(mod.git_danger(root), [("local", key)])
                with self.assertRaises(mod.GitConfigDanger):
                    mod.build(root)

    def test_cli_writes_json_and_usage(self):
        root = self._tmp({"a.py": b"x\n"})
        with tempfile.TemporaryDirectory() as out:
            r = subprocess.run([sys.executable, "-I", CLI, root, "--out", out],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(os.path.join(out, "scan-prep.json"), encoding="utf-8") as fh:
                doc = json.load(fh)
        self.assertEqual(doc["target_path"], mod.canonical_path(root))
        self.assertEqual(subprocess.run([sys.executable, "-I", CLI], capture_output=True).returncode, 2)

    def test_scope_json_for_agents(self):
        # 43-character paths, the average of a real 759-file repo
        files = [{"path": "apps/web/src/components/mod%02d/Widget%03d.tsx" % (i % 40, i),
                  "class": ("code", "config", "test", "doc")[i % 4], "lines": 10, "sha256": "f" * 64} for i in range(759)]
        lead = {"commit": "a" * 40, "path": ".env", "line": 1, "pattern": "credential-assignment", "length": 9,
                "hash8": "0badf00d", "context": ["API_KEY=[REDACTED]"], "classification": "looks-live"}
        doc = {"target_path": "C:/repo", "repo_slug": "repo-1", "git": True, "commit": "b" * 40, "dirty": False,
               "files": files, "ignored_tracked": ["dist/app.js"], "lockfiles": [], "excluded_bundles": [],
               "skipped_links": [], "unreadable": [], "history_leads": [lead], "history_leads_truncated": False,
               "lens_starts": {"crypto": [files[0]["path"]], "iac": []}}
        with tempfile.TemporaryDirectory() as out, mock.patch.object(mod, "build", return_value=doc):
            self.assertEqual(mod.main(["scan_prep.py", out, "--out", out]), 0)
            with open(os.path.join(out, "scope.json"), "rb") as fh:
                raw = fh.read()
            with open(os.path.join(out, "scan-prep.json"), encoding="utf-8") as fh:
                prep = json.load(fh)
        scope = json.loads(raw.decode("utf-8"))
        self.assertLess(len(raw), 40000)
        self.assertEqual(list(scope), ["target_path", "commit", "ignored_tracked", "history_leads", "lens_starts", "files"])
        self.assertEqual(sorted(p for paths in scope["files"].values() for p in paths), sorted(_paths(prep)))
        self.assertEqual(scope["files"]["test"][:2], [files[2]["path"], files[6]["path"]])
        self.assertEqual(scope["history_leads"], [{k: v for k, v in lead.items() if k != "hash8"}])
        self.assertNotIn(b"f" * 64, raw)

    def test_scope_json_fits_one_read(self):
        files = [{"path": "apps/web/src/components/mod%02d/Widget%03d.tsx" % (i % 40, i),
                  "class": ("code", "config", "test", "doc")[i % 4], "lines": 10, "sha256": "f" * 64} for i in range(758)]
        context = ['  "api": {', '    "base_url": "https://api.example.invalid/v1",', '    "API_KEY": "[REDACTED]",',
                   '    "timeout": 30', "  },"]
        leads = [{"commit": "%040x" % i, "path": "config/settings_%02d.json" % i, "line": 3, "length": 40,
                  "pattern": "credential-assignment", "hash8": "%08x" % i, "context": context,
                  "classification": "looks-live"} for i in range(74)]
        lens = {k: [f["path"] for f in files[j::6][:50]] for j, k in enumerate(LENSES)}  # 300 entries
        doc = {"target_path": "C:/repo", "repo_slug": "repo-1", "git": True, "commit": "b" * 40, "dirty": False,
               "files": files, "ignored_tracked": ["dist/app.js"], "lockfiles": [], "excluded_bundles": [],
               "skipped_links": [], "unreadable": [], "history_leads": leads, "history_leads_truncated": False,
               "lens_starts": lens}
        with tempfile.TemporaryDirectory() as out, mock.patch.object(mod, "build", return_value=doc):
            self.assertEqual(mod.main(["scan_prep.py", out, "--out", out]), 0)
            with open(os.path.join(out, "scope.json"), encoding="utf-8") as fh:
                text = fh.read()
        lines, scope = text.splitlines(), json.loads(text)
        # the Read tool returns 2,000 lines and cuts a line at 2,000 characters
        self.assertLess(len(lines), 2000)
        self.assertLess(max(map(len, lines)), 2000)
        self.assertEqual(list(scope), ["target_path", "commit", "ignored_tracked", "history_leads", "lens_starts", "files"])
        self.assertEqual(sorted(p for paths in scope["files"].values() for p in paths), sorted(_paths(doc)))
        self.assertEqual((scope["lens_starts"], len(scope["history_leads"])), (lens, 74))

    def _history_repo(self, name, body, delete=True):
        root = self._tmp({"a.py": b"x = 1\n"})
        _write(root, name, body.encode())
        _commit(root, "add")
        if delete:
            os.remove(os.path.join(root, name))
            _commit(root, "del")
        return root

    def test_history_secret_removed_from_head(self):
        token = secrets.token_hex(20)
        root = self._history_repo("cfg/settings.py", 'A = 1\nDEPLOY_TOKEN = "%s"\nB = 2\n' % token)
        doc = mod.build(root)
        self.assertEqual(len(doc["history_leads"]), 1)
        lead = doc["history_leads"][0]
        self.assertEqual((lead["path"], lead["line"], lead["length"], lead["hash8"], lead["classification"]),
                         ("cfg/settings.py", 2, 40, _h8(token), "looks-live"))
        self.assertEqual(lead["context"], ["A = 1", 'DEPLOY_TOKEN = "[REDACTED]"', "B = 2"])
        self.assertNotIn(token, json.dumps(doc))
        self.assertFalse(doc["history_leads_truncated"])
        with tempfile.TemporaryDirectory() as out:
            r = subprocess.run([sys.executable, "-I", CLI, root, "--out", out], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(os.path.join(out, "scan-prep.json"), encoding="utf-8") as fh:
                everything = fh.read() + r.stdout + r.stderr
        self.assertNotIn(token[:12], everything)

    def test_pem_body_never_in_context(self):
        body = secrets.token_hex(30)
        pem = "-----BEGIN RSA PRIVATE KEY-----\n%s\n-----END RSA PRIVATE KEY-----\n" % body
        root = self._history_repo("cfg/settings.py", pem + 'DEPLOY_TOKEN = "%s"\n' % secrets.token_hex(20))
        doc = mod.build(root)
        by = {l["pattern"]: l for l in doc["history_leads"]}
        self.assertEqual(by["credential-assignment"]["context"],
                         ["-----BEGIN RSA PRIVATE KEY-----", 'DEPLOY_TOKEN = "[REDACTED]"'])
        self.assertEqual(by["private-key"]["context"], ["-----BEGIN RSA PRIVATE KEY-----"])
        self.assertNotIn(body, json.dumps(doc))

    def test_same_secret_two_commits_one_lead(self):
        token = secrets.token_hex(20)
        root = self._history_repo("settings.py", 'A_TOKEN = "%s"\n' % token, delete=False)
        _write(root, "settings.py", ('A_TOKEN = "%s"\nB = 1\n' % token).encode())
        _commit(root, "edit")
        leads = mod.build(root)["history_leads"]
        self.assertEqual([(l["commit"], l["hash8"]) for l in leads],
                         [(_git_out(root, "rev-parse", "HEAD"), _h8(token))])

    def test_read_budget(self):
        root = self._history_repo("settings.py", 'A_TOKEN = "%s"\n' % secrets.token_hex(20), delete=False)
        for i in range(4):
            _write(root, "settings.py", ('A_TOKEN = "%s"\n' % secrets.token_hex(20)).encode())
            _commit(root, "c%d" % i)
        real, shows = subprocess.run, []

        def spy(cmd, *a, **k):
            if "cat-file" in cmd and "show" not in cmd:
                shows.append(cmd)
            return real(cmd, *a, **k)
        with mock.patch.object(mod, "MAX_READS", 2), mock.patch.object(mod.subprocess, "run", spy):
            doc = mod.build(root)
        self.assertEqual(len(shows), 2)
        self.assertEqual(len(doc["history_leads"]), 2)
        self.assertTrue(doc["history_leads_truncated"])

    def test_yaml_block_and_indented_values(self):
        body = ("db:\n  password: |\n    s3cretValue99\n  token:\n    t0kenValue77\n  api_key:\n"
                "other: 1\n")
        root = self._history_repo("config/app.yml", body)
        leads = {l["line"]: l for l in mod.build(root)["history_leads"]}
        self.assertEqual(sorted(leads), [2, 4, 6])
        got = {n: (l["length"], l["hash8"], l["classification"]) for n, l in leads.items()}
        self.assertEqual(got, {2: (13, _h8("s3cretValue99"), "looks-live"), 4: (12, _h8("t0kenValue77"), "looks-live"),
                               6: (0, _h8(""), "empty")})
        self.assertEqual(leads[4]["context"], ["  password: |", "    [REDACTED]", "  token:",
                                               "    [REDACTED]", "  api_key:"])
        dumped = json.dumps(leads)
        self.assertNotIn("s3cretValue99", dumped)
        self.assertNotIn("t0kenValue77", dumped)

    def test_parenthesised_and_triple_quoted_values(self):
        body = 'API_TOKEN = (\n    "abcdef123456"\n    "ghijkl"\n)\nDB_PASSWORD = """\nzyxwv98765\n"""\nX = 1\n'
        root = self._history_repo("settings.py", body)
        leads = {l["line"]: l for l in mod.build(root)["history_leads"]}
        self.assertEqual({n: (l["hash8"], l["classification"]) for n, l in leads.items()},
                         {1: (_h8("abcdef123456"), "looks-live"), 5: (_h8("zyxwv98765"), "looks-live")})
        self.assertEqual(leads[1]["context"], ["API_TOKEN = (", '    "[REDACTED]"', '    "[REDACTED]"'])
        self.assertEqual(leads[5]["context"], ['    "[REDACTED]"', ")", 'DB_PASSWORD = """', "[REDACTED]", '"""'])
        for value in ("abcdef123456", "ghijkl", "zyxwv98765"):
            self.assertNotIn(value, json.dumps(leads))

    def test_mapping_under_a_sensitive_key_is_not_hidden(self):
        body = "credentials:\n  username: admin\n  region: eu-west-1\n  password: p4ssValue66\nother: 1\n"
        root = self._history_repo("config/app.yml", body)
        leads = {l["line"]: l for l in mod.build(root)["history_leads"]}
        self.assertEqual(sorted(leads), [1, 4])
        self.assertEqual((leads[1]["length"], leads[1]["classification"]), (0, "empty"))
        self.assertEqual(leads[4]["context"], ["  username: admin", "  region: eu-west-1", "  password: [REDACTED]",
                                               "other: 1"])
        self.assertNotIn("p4ssValue66", json.dumps(leads))

    def test_lead_values_read_with_the_shebang(self):
        text = "password:\n  hunter2hunter2\n"
        plain = [v for _, _, v, _ in mod._match_values(text, "deploy/config")]
        shell = [v for _, _, v, _ in mod._match_values("#!/bin/sh\n" + text, "deploy/config")]
        self.assertEqual((plain, shell), (["hunter2hunter2"], [""]))

    def test_each_blob_masked_once(self):
        body = "A_TOKEN = 'abcd1234efgh'\nB_TOKEN = 'ijkl5678mnop'\nC_SECRET = 'qrst9012uvwx'\n"
        root = self._history_repo("settings.py", body)
        real, calls = mod.mask_lines, []

        def spy(*a, **k):
            calls.append(1)
            return real(*a, **k)
        with mock.patch.object(mod, "mask_lines", spy):
            leads = mod.build(root)["history_leads"]
        self.assertEqual((len(leads), len(calls)), (3, 1))
        self.assertEqual(leads[2]["context"], ["A_TOKEN = '[REDACTED]'", "B_TOKEN = '[REDACTED]'",
                                               "C_SECRET = '[REDACTED]'"])

    def test_context_masked_by_the_file_type(self):
        env = "DEBUG=1\nDJANGO_SECRET_KEY=k3(x9!m@q#z8)w\nDB_PASSWORD=hunter2\n"
        settings = "A = 1\napp.secret_key = b'k3x9mQ2w8e7rT5'\nAPI_KEY = `abcd1234efgh`\n"
        for name, body, values in ((".env", env, ("k3(x9!m@q#z8)w", "hunter2")),
                                   ("app/settings.py", settings, ("k3x9mQ2w8e7rT5", "abcd1234efgh"))):
            with self.subTest(name=name):
                root = self._history_repo(name, body)
                dumped = json.dumps(mod.build(root)["history_leads"])
                for value in values:
                    self.assertFalse(value in dumped)  # not assertNotIn, whose message would print it
                self.assertIn("[REDACTED]", dumped)

    def test_lead_value_read_past_a_quoted_comment(self):
        # a trailing comment with a quoted word keeps a bracket value's string lines (the file's comment rule)
        text = 'API_TOKENS = [\n    "abcd1234efgh",  # rotated from "old"\n]\n'
        found = list(mod._match_values(text, "app/settings.py"))
        self.assertEqual([(line, val, held) for line, _, val, held in found], [(1, "abcd1234efgh", [1])])

    def test_lead_values_of_a_large_blob_found_fast(self):
        # task-R-breaker.md B1: a 146 KB blob of bracket values takes one bracket pass, not one per value
        import time
        text = "".join('X_PASSWORD_%d = (\n    "abcd%dxyz"\n)\n' % (i, i) for i in range(3710))
        start = time.perf_counter()
        found = list(mod._match_values(text, "app/settings.py"))
        elapsed = time.perf_counter() - start
        self.assertGreaterEqual(len(text), 146000)
        self.assertEqual([(line, val) for line, _, val, _ in found][:2], [(1, "abcd0xyz"), (4, "abcd1xyz")])
        self.assertLess(elapsed, 3.0)

    def test_lead_value_never_a_mapping_key(self):
        # a `{` mapping opens no multi-line value, so its first key is never hashed as the value
        found = list(mod._match_values('API_KEYS = {\n    "prod": "abcd1234efgh",\n}\n', "app/settings.py"))
        self.assertEqual([(line, val, held) for line, _, val, held in found], [(1, "", [])])

    def test_history_probe_contexts_hold_no_value(self):
        # reviewer probe hist_head.py: each lead's context, cut from the blob masked once, keeps no piece of the value
        s = "Qz7mWp4k" + "Rt9x"
        cases = [("config/app.yml", "db:\n  host: x\n  password: correct horse %s\n  user: a\n" % s),
                 ("config.py", 'A = 1\nSECRET_KEY = os.getenv("SECRET_KEY") or "%s"\nB = 2\n' % s),
                 (".gitconfig", "[github]\n\tuser = me\n\ttoken = %s\n" % s),
                 ("config.yml.example", "db:\n  password: %s\n" % s),
                 ("settings.json.dist", '{\n  "password": "%s"\n}\n' % s),
                 ("config/app.yml", "creds: {user: a, password: %s}\n" % s),
                 ("config/app.yml", "token:\n  # rotated\n  %s\n" % s),
                 ("config/app.yml", "password: |\n  %s\n" % s),
                 ("app/settings.py", 'API_KEY = (\n    "%s"\n)\n' % s),
                 ("config/app.yml", "password:\n  - %s\n" % s),
                 ("config/app.yml", "password: [%s, other]\n" % s),
                 ("app/config.js", "module.exports = {\n  secret: process.env.S || '%s',\n};\n" % s)]
        for path, text in cases:
            found = list(mod._match_values(text, path))
            masked = mod._masked(text, path)
            with self.subTest(path=path, text=text[:12]):
                self.assertTrue(found)
                for line, _, _, _ in found:
                    at = masked[1][line - 1] - 1
                    dumped = json.dumps(masked[0][max(0, at - 2):at + 3])
                    self.assertFalse(any(s[i:i + 4] in dumped for i in range(len(s) - 3)))

    def test_deleted_private_key_is_a_lead(self):
        rows = [base64.b64encode(os.urandom(48)).decode() for _ in range(3)]
        pem = "-----BEGIN OPENSSH PRIVATE KEY-----\n%s\n-----END OPENSSH PRIVATE KEY-----\n" % "\n".join(rows)
        root = self._history_repo(".ssh/id_rsa", pem)
        (lead,) = mod.build(root)["history_leads"]
        self.assertEqual({k: lead[k] for k in ("path", "line", "pattern", "length", "hash8", "context", "classification")},
                         {"path": ".ssh/id_rsa", "line": 1, "pattern": "private-key", "length": 192,
                          "hash8": _h8("".join(rows)), "context": ["-----BEGIN OPENSSH PRIVATE KEY-----"],
                          "classification": "looks-live"})
        for row in rows:
            self.assertNotIn(row[:16], json.dumps(lead))
        root = self._history_repo("key.pem", "-----BEGIN PRIVATE KEY-----\nXXXXXXXXXXXX\n-----END PRIVATE KEY-----\n")
        self.assertEqual([l["classification"] for l in mod.build(root)["history_leads"]], ["placeholder"])

    def test_placeholder_classified(self):
        root = self._history_repo("settings.py", 'PASSWORD = "CHANGE_ME"\n')
        self.assertEqual([l["classification"] for l in mod.build(root)["history_leads"]], ["placeholder"])

    def test_template_classified(self):
        root = self._history_repo("settings.py", 'PASSWORD = "${DB_PASSWORD}"\n')
        self.assertEqual([l["classification"] for l in mod.build(root)["history_leads"]], ["template"])

    def test_test_key_and_empty_classified(self):
        root = self._history_repo("settings.py", 'API_KEY = "sk_test_abcdefgh12345678"\nSECRET = ""\n')
        got = sorted(l["classification"] for l in mod.build(root)["history_leads"])
        self.assertEqual(got, ["empty", "test-key"])

    def test_history_subfolder_target(self):
        token = secrets.token_hex(20)
        root = self._tmp({"pkg/a.py": b"x\n", "other/settings.py": b'T_TOKEN = "%s"\n' % secrets.token_hex(20).encode()})
        _write(root, "pkg/cfg/settings.py", b'D_TOKEN = "%s"\n' % token.encode())
        _commit(root)
        leads = mod.build(os.path.join(root, "pkg"))["history_leads"]
        self.assertEqual([(l["path"], l["hash8"]) for l in leads], [("cfg/settings.py", _h8(token))])

    def test_history_truncated(self):
        body = "".join('K%d_TOKEN = "%s"\n' % (i, secrets.token_hex(8)) for i in range(5))
        root = self._history_repo("settings.py", body)
        with mock.patch.object(mod, "MAX_LEADS", 3):
            doc = mod.build(root)
        self.assertEqual(len(doc["history_leads"]), 3)
        self.assertTrue(doc["history_leads_truncated"])

    def test_history_bounded(self):
        root = self._history_repo("settings.py", 'A_TOKEN = "%s"\n' % secrets.token_hex(20))
        real, seen = subprocess.run, []

        def spy(cmd, *a, **k):
            seen.append(list(cmd))
            return real(cmd, *a, **k)
        with mock.patch.object(mod.subprocess, "run", spy):
            mod.build(root)
        logs = [c[c.index("log"):] for c in seen if "log" in c]
        self.assertTrue(logs)
        for c in logs:
            self.assertFalse({"-p", "--patch", "-u", "--cc", "-c", "--raw"} & set(c), c)
        self.assertFalse([c for c in seen if "diff" in c])
        self.assertFalse([c for c in seen if "show" in c])
        self.assertTrue([c for c in seen if "cat-file" in c and "blob" in c])

    def test_lens_starts(self):
        root = self._tmp({
            "h.py": b"import hashlib\n", "d.py": b"import pickle\nx = pickle.loads(b)\n",
            "Dockerfile": b"FROM x\n", "infra/main.tf": b"a = 1\n",
            "ml.py": b"from openai import OpenAI\n", "ai.js": b"require('anthropic')\n",
            "m.c": b"void f(){ memcpy(a, b, n); }\n", "m.py": b"memcpy(a)\n",
            "etl.py": b"import argparse, csv\n", "plain.py": b"x = 1\n", "README.md": b"import hashlib\n"})
        ls = mod.build(root)["lens_starts"]
        self.assertEqual(ls, {"crypto": ["h.py"], "deserialization": ["d.py"], "iac": ["Dockerfile", "infra/main.tf"],
                              "memory-safety": ["m.c"], "batch-etl": ["etl.py"], "ai-llm": ["ai.js", "ml.py"]})

    def _reach(self, root, finding):
        with tempfile.TemporaryDirectory() as out:
            path = os.path.join(out, "prior.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"findings": [finding]}, fh)
            return mod.build(root, mod.load_prior(path))["history_reachable"]

    def _repin(self, root, finding):
        with tempfile.TemporaryDirectory() as out:
            path = os.path.join(out, "prior.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"findings": [finding]}, fh)
            return mod.build(root, mod.load_prior(path)).get("history_repin")

    def test_history_commit_reachability(self):
        root = self._tmp({"a.py": b"x\n"})
        sha = _git_out(root, "rev-parse", "HEAD")
        branch = _git_out(root, "branch", "--show-current")
        f1 = _prior(commit=sha, file="a.py")
        self.assertEqual(self._reach(root, f1), {f1["id"]: True})
        _git(root, "checkout", "-q", "--orphan", "fresh")
        _git(root, "rm", "-rfq", ".")
        _write(root, "b.py", b"y\n")
        _commit(root, "fresh")
        _git(root, "branch", "-D", branch)
        _gc(root)
        self.assertEqual(self._reach(root, f1), {f1["id"]: False})
        # no lead matched, but the leads were cut short or there was no hash to match one: unknown, never fixed
        self.assertEqual(self._reach(root, _prior(commit=sha, file="a.py", secret_hash8=None)), {f1["id"]: None})
        with mock.patch.object(mod, "_history_leads", return_value=([], True)):
            self.assertEqual(self._reach(root, f1), {f1["id"]: None})
        f2 = _prior(commit="0" * 40, file="b.py")
        self.assertEqual(self._reach(root, f2), {f2["id"]: False})
        self.assertEqual(self._reach(root, _prior(commit=None, secret_hash8=None)), {})

    def test_rebased_secret_still_reachable(self):
        token = secrets.token_hex(20)
        root = self._tmp({"a.py": b"x\n"})
        _write(root, "cfg/settings.py", ('DEPLOY_TOKEN = "%s"\n' % token).encode())
        _commit(root, "secret")
        old = _git_out(root, "rev-parse", "HEAD")
        _git(root, *IDENT, "commit", "-q", "--amend", "-m", "new")
        new = _git_out(root, "rev-parse", "HEAD")
        os.remove(os.path.join(root, "cfg/settings.py"))
        _commit(root, "del")
        _gc(root)
        probe = subprocess.run(["git", "-C", root, "cat-file", "-e", old], capture_output=True)
        self.assertNotEqual(probe.returncode, 0)
        finding = _prior(commit=old, file="cfg/settings.py", secret_hash8=_h8(token))
        self.assertEqual(self._reach(root, finding), {finding["id"]: True})
        self.assertEqual(self._repin(root, finding), {finding["id"]: new})
        self.assertEqual(self._repin(root, dict(finding, commit=new)), {})
        finding["secret_hash8"] = _h8("other")
        self.assertEqual(self._reach(root, finding), {finding["id"]: False})
        self.assertEqual(self._repin(root, finding), {})

    def test_cli_prior_writes_reachability(self):
        root = self._tmp({"a.py": b"x\n"})
        sha = _git_out(root, "rev-parse", "HEAD")
        with tempfile.TemporaryDirectory() as out:
            prior = os.path.join(out, "prior.json")
            with open(prior, "w", encoding="utf-8") as fh:
                json.dump({"findings": [_prior(commit=sha, file="a.py")]}, fh)
            r = subprocess.run([sys.executable, "-I", CLI, root, "--out", out, "--prior", prior],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(os.path.join(out, "scan-prep.json"), encoding="utf-8") as fh:
                self.assertEqual(json.load(fh)["history_reachable"], {_prior(commit=sha, file="a.py")["id"]: True})

    def test_prior_missing_or_malformed_exits_2(self):
        root = self._tmp({"a.py": b"x\n"})
        with tempfile.TemporaryDirectory() as out:
            bad = os.path.join(out, "bad.json")
            with open(bad, "w", encoding="utf-8") as fh:
                fh.write("{nope")
            for prior in (bad, os.path.join(out, "missing.json")):
                r = subprocess.run([sys.executable, "-I", CLI, root, "--out", out, "--prior", prior],
                                   capture_output=True, text=True)
                self.assertEqual(r.returncode, 2)
                self.assertTrue(r.stderr.strip())
            self.assertFalse(os.path.exists(os.path.join(out, "scan-prep.json")))

    def test_slug_matches_worked_example(self):
        self.assertEqual(mod.slug_for("C:/dev/demo"), "demo-f116a647")
        self.assertTrue(mod.slug_for("C:/dev/My Cool App!").startswith("my-cool-app--"))


if __name__ == "__main__":
    unittest.main()
