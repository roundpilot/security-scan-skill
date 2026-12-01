#!/usr/bin/env python3
"""Rehearse a first scan and an incremental rescan of the fixture repo end to end, with canned agent replies."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
ASSETS = os.path.join(ROOT, "skills", "security-scan", "assets")
BUILDER = os.path.join(HERE, "fixtures", "build_fixture_repo.py")
PATCH = os.path.join(HERE, "fixtures", "rescan", "fix-two.patch")
sys.path.insert(0, os.path.join(ROOT, "hooks"))
sys.path.insert(0, ASSETS)

import capture  # noqa: E402
from finding_id import finding_id  # noqa: E402

CVSS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
SEV = {"likelihood": "high", "impact": "high", "overall": "high"}
GIT = ["-c", "core.autocrlf=false", "-c", "commit.gpgsign=false", "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
STATE = ("survey-map.md", "threat-model.md", "boundary-files.json")
SQLI = finding_id("app/routes.py", "CWE-89", "search")
REDIRECT = finding_id("app/routes.py", "CWE-601", "go")
SECRET = finding_id("app/legacy_settings.py", "CWE-798", "LEGACY_API_TOKEN")


def py(script, *args):
    return subprocess.run([sys.executable, "-I", os.path.join(ASSETS, script)] + list(args),
                          capture_output=True, text=True, encoding="utf-8")


def git(repo, *args):
    return subprocess.run(["git", "-C", repo] + GIT + list(args), capture_output=True, text=True, check=True).stdout


def groups(stdout):
    return [line.split(": ", 1)[1].split() for line in stdout.splitlines() if re.match(r"group-\d+: ", line)]


def load(*parts):
    with open(os.path.join(*parts), encoding="utf-8") as fh:
        return json.load(fh)


def line_of(path, needle):
    with open(path, encoding="utf-8") as fh:
        return next(n for n, line in enumerate(fh, 1) if needle in line)


def copy(src, dst, names):
    os.makedirs(dst, exist_ok=True)
    for name in names:
        if os.path.exists(os.path.join(src, name)):
            shutil.copy(os.path.join(src, name), dst)


def record(file, start, end, src, sink, sym, cwe, vclass, snippet, title, **kw):
    r = {"file": file, "line_start": start, "line_end": end, "vuln_class": vclass, "cwe": cwe, "title": title,
         "impact": "i", "description": "d", "exploit_scenario": "e", "preconditions": [], "recommendation": "r",
         "code_snippet": snippet, "source_ref": "%s:%d" % (file, src), "sink_ref": "%s:%d" % (file, sink),
         "sink_symbol": sym, "intended_behavior": "i", "root_cause": "r", "lens": "chunk", "threat_ids": ["T1"],
         "confidence": {"score": 0.9, "reason": "traced"}, "severity": dict(SEV)}
    r.update(kw)
    return r


class Rehearsal(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.target = os.path.join(tmp.name, "repo")
        self.mem = os.path.join(tmp.name, "memory")
        self.out = os.path.join(self.target, "security-scan")
        self.assertEqual(subprocess.run([sys.executable, "-I", BUILDER, self.target], capture_output=True).returncode, 0)
        self.agents = 0

    def reply(self, work, kind, text, description=""):
        self.agents += 1
        capture.record(work, "PreToolUse", {"agent_type": "security-scan:" + kind, "agent_id": "a%d" % self.agents,
                                            "description": description, "text": text, "transcript_path": None})

    def ok(self, proc, codes=(0,)):
        self.assertIn(proc.returncode, codes, proc.stdout + proc.stderr)
        return proc.stdout

    def write(self, work, name, data):
        with open(os.path.join(work, name), "w", encoding="utf-8") as fh:
            json.dump(data, fh) if not isinstance(data, str) else fh.write(data)

    def finish(self, work, n, mode, prior_runs):
        """s6 replies to every group, then s9 to s11; returns the final findings.json."""
        prep = load(work, "scan-prep.json")
        run = {"id": "%s-run-%d" % (prep["repo_slug"], n), "n": n, "target_path": prep["target_path"],
               "repo_slug": prep["repo_slug"], "commit": prep["commit"], "dirty": prep["dirty"],
               "date": "2026-12-0%dT10:00:00Z" % n, "file_count": len(prep["files"]),
               "tech_stack": ["python", "flask"], "mode": mode, "prior_runs": prior_runs}
        cov = {"chunks_planned": 1, "chunks_completed": 1, "lenses_run": ["obvious-things"], "lenses_skipped": [],
               "truncation_notes": []}
        for name, data in (("run.json", run), ("coverage.json", cov), ("s7.json", []), ("s8.json", [])):
            self.write(work, name, data)
        copy(self.mem, os.path.join(work, "ledger"), ["ledger.json"])
        self.ok(py("ledger.py", "update", os.path.join(work, "ledger"), work, "--run", str(n)))
        findings = os.path.join(self.out, "findings.json")
        self.ok(py("assemble_findings.py", work, "--run", os.path.join(work, "run.json"), "--s7",
                   os.path.join(work, "s7.json"), "--s8", os.path.join(work, "s8.json"), "--coverage",
                   os.path.join(work, "coverage.json"), "--out", findings))
        out = self.ok(py("check_snippets_match_source.py", findings, self.target, "--write-bundles",
                         os.path.join(work, "s10"), "--skip-ids", os.path.join(work, "s10-skip.json"),
                         "--restored", os.path.join(work, "s5.json")))
        bundled = groups(out)
        for ids in bundled:
            self.reply(work, "s10", "".join("ID: %s\nVERIFIED\n" % i for i in ids), "s10")
        self.ok(py("apply_s10.py", findings, work, "--history", self.mem))
        self.ok(py("validate_findings.py", findings))
        self.assertEqual(len(self.ok(py("render_report.py", findings, "--template-dir", ASSETS,
                                        "--out-dir", self.out)).splitlines()), 2)
        with open(findings, encoding="utf-8") as fh:
            doc = json.load(fh)
        copy(self.out, os.path.join(self.mem, "run-%d" % n), ["findings.json"])
        copy(os.path.join(work, "ledger"), self.mem, ["ledger.json"])
        copy(work, self.mem, STATE)
        return doc, bundled

    def s6(self, work, stdout):
        for ids in groups(stdout):
            self.reply(work, "s6", "".join("ID: %s\nVERDICT: TRUE_POSITIVE (confidence: 9/10) — reached\nCVSS: %s\n"
                                           % (i, CVSS) for i in ids), "s6")

    def test_first_scan_then_incremental_rescan(self):
        routes = os.path.join(self.target, "app", "routes.py")
        # run 1: additive first scan
        work = os.path.join(self.mem, "work", "run-1")
        self.ok(py("scan_prep.py", self.target, "--out", work))
        prep = load(work, "scan-prep.json")
        (lead,) = [l for l in prep["history_leads"] if l["path"] == "app/legacy_settings.py"]
        token = re.search(r'"([0-9a-f]{40})"', git(self.target, "cat-file", "blob",
                                                   lead["commit"] + ":app/legacy_settings.py")).group(1)
        for name, text in (("survey-map.md", "routes in app/routes.py\n"), ("threat-model.md", "T1 web input\n"),
                           ("boundary-files.json", '["app/__init__.py"]')):
            self.write(work, name, text)
        sql, redirect = line_of(routes, "LIKE '%{query}%'"), line_of(routes, 'return redirect(request.args')
        cands = [
            record("app/routes.py", sql, sql + 1, line_of(routes, 'query = request.args'), sql + 1, "search", "CWE-89",
                   "injection", 'sql = f"SELECT id, username, email FROM users WHERE username LIKE \'%{query}%\'"\n'
                   "rows = conn.execute(sql).fetchall()", "SQL injection in user search"),
            record("app/routes.py", redirect, redirect, redirect, redirect, "go", "CWE-601", "open-redirect",
                   'return redirect(request.args.get("next", "/"))', "Open redirect in /go"),
            record("app/legacy_settings.py", 1, 1, 1, 1, "LEGACY_API_TOKEN", "CWE-798", "hardcoded-credential",
                   lead["context"][0], "API token in git history", commit=lead["commit"]),
        ]
        self.reply(work, "s4", "```json\n%s\n```" % json.dumps({"candidates": cands, "positive_controls": [],
                                                                  "files_examined": 3, "held_back": ""}), "chunk: app")
        stdout = self.ok(py("prefilter.py", work, "--target", self.target, "--history", self.mem, "--mode", "additive"))
        self.assertEqual(sorted(i for g in groups(stdout) for i in g), sorted([SQLI, REDIRECT, SECRET]))
        self.s6(work, stdout)
        doc, bundled = self.finish(work, 1, "additive", [])
        self.assertEqual(sorted(f["id"] for f in doc["findings"]), sorted([SQLI, REDIRECT, SECRET]))
        self.assertEqual(sorted(i for g in bundled for i in g), sorted([SQLI, REDIRECT, SECRET]))
        self.assertTrue(all("s10" in f["verification"]["verified_by"] for f in doc["findings"]))

        # run 2: one real fix, one bypassable fix
        git(self.target, "apply", PATCH)
        git(self.target, "commit", "-q", "-am", "Fix search and redirect")
        work = os.path.join(self.mem, "work", "run-2")
        self.ok(py("scan_prep.py", self.target, "--out", work, "--prior", os.path.join(self.mem, "run-1", "findings.json")))
        copy(self.mem, work, STATE)
        self.ok(py("ledger.py", "diff", self.mem, work))
        changes = load(work, "changes.json")
        self.assertEqual((changes["changed"], changes["boundary_changed"]), (["app/routes.py"], False))
        stdout = self.ok(py("prefilter.py", work, "--fixcheck", "--history", self.mem, "--target", self.target,
                            "--mode", "incremental"))
        self.assertEqual([sorted(g) for g in groups(stdout)], [sorted([SQLI, REDIRECT])])
        sent = {r["id"]: r for r in load(work, "fixcheck", "group-1.json")["findings"]}
        src, sink = line_of(routes, 'target = request.args.get("next"'), line_of(routes, "return redirect(target)")
        gap = dict(sent[REDIRECT], line_start=src, line_end=sink, source_ref="app/routes.py:%d" % src,
                   sink_ref="app/routes.py:%d" % sink, description="//evil.example passes the new check",
                   code_snippet='target = request.args.get("next", "/")\nif not target.startswith("/"):\n'
                                '    target = "/"\nreturn redirect(target)')
        gap.pop("history_reachable", None)
        fixed_reason = "query bound as a parameter at app/routes.py:%d" % line_of(routes, "LIKE ?")
        checks = [{"id": SQLI, "verdict": "fixed", "reason": fixed_reason, "record": None},
                  {"id": REDIRECT, "verdict": "gap", "reason": "//evil.example passes startswith at app/routes.py:%d"
                   % (src + 1), "record": gap}]
        self.reply(work, "fix-check", "```json\n%s\n```" % json.dumps({"checks": checks}), "fix-check: group-1")
        self.reply(work, "s4", "```json\n%s\n```" % json.dumps({"candidates": [], "positive_controls": [],
                                                                  "files_examined": 1, "held_back": ""}),
                   "chunk: changed routes")
        stdout = self.ok(py("prefilter.py", work, "--target", self.target, "--history", self.mem, "--mode", "incremental"))
        self.assertEqual(groups(stdout), [[REDIRECT]])
        with open(os.path.join(work, "s10-skip.json"), encoding="utf-8") as fh:
            self.assertEqual(json.load(fh), [SECRET])
        self.s6(work, stdout)
        doc, bundled = self.finish(work, 2, "incremental", [{"n": 1, "date": "2026-12-01T10:00:00Z", "findings_count": 3}])
        by = {f["id"]: f for f in doc["findings"]}
        self.assertEqual(doc["run"]["fixed"], [{"id": SQLI, "title": "SQL injection in user search", "reason": fixed_reason}])
        self.assertEqual(sorted(by), sorted([REDIRECT, SECRET]))
        self.assertEqual((by[REDIRECT]["fix_check"]["verdict"], by[REDIRECT]["fix_check"]["run"]), ("gap", 2))
        self.assertEqual(by[SECRET]["status"], "carried")
        self.assertIn("s10-skipped-unchanged", by[SECRET]["verification"]["verified_by"])
        self.assertEqual((bundled, doc["run"]["apparently_fixed"]), ([[REDIRECT]], []))
        with open(os.path.join(self.out, os.path.basename(self.target) + "_2026-12-02_run-2_report.md"),
                  encoding="utf-8") as fh:
            self.assertIn("- **Fixed this run:**\n  - `%s`" % SQLI, fh.read())
        for folder in (self.mem, self.out):
            for dirpath, _, names in os.walk(folder):
                for name in names:
                    with open(os.path.join(dirpath, name), "rb") as fh:
                        self.assertNotIn(token.encode(), fh.read(), os.path.join(dirpath, name))


if __name__ == "__main__":
    unittest.main()
