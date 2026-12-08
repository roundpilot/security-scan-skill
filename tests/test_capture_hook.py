#!/usr/bin/env python3
"""Test suite for hooks/capture.py."""
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "hooks"))

import capture as mod  # noqa: E402

FIX = os.path.join(HERE, "fixtures", "hook-payloads")
SID = "sess-1"
AID = "a8de1c9bfbd587251"
S4_JSON = ('```json\n{"candidates": [{"title": "t", "evidence": "%s"}], "positive_controls": [], '
           '"files_examined": 1, "held_back": ""}\n```')
LIVE = "sk_live_" + "abcdef1234567890"


def sample(name, **kw):
    with open(os.path.join(FIX, name), encoding="utf-8") as f:
        p = json.load(f)
    p.update(kw)
    return p


def handback(agent_type, text, **kw):
    kw.setdefault("session_id", SID)
    p = sample("pretooluse-subagenthandback.json", agent_type=agent_type, **kw)
    p["tool_input"] = {"message": text}
    return p


class CaptureTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.work = os.path.join(self.tmp.name, "work")
        os.makedirs(self.work)
        self.marker = os.path.join(self.tmp.name, "active-run.json")
        orig = mod.marker_path
        mod.marker_path = lambda: self.marker
        self.addCleanup(setattr, mod, "marker_path", orig)
        with open(self.marker, "w", encoding="utf-8") as f:
            json.dump({"work_dir": self.work, "session_id": SID}, f)

    def run_hook(self, payload):
        raw = payload if isinstance(payload, str) else json.dumps(payload)
        out = io.StringIO()
        old = sys.stdin
        sys.stdin = io.TextIOWrapper(io.BytesIO(raw.encode("utf-8")), encoding="utf-8")
        try:
            with contextlib.redirect_stdout(out):
                code = mod.main()
        finally:
            sys.stdin = old
        self.assertEqual(out.getvalue(), "")
        self.assertEqual(code, 0)

    def path(self):
        return os.path.join(self.work, "agents", AID + ".json")

    def rec(self):
        with open(self.path(), encoding="utf-8") as f:
            return json.load(f)

    def test_ignores_other_agents(self):
        self.run_hook(handback("spike:probe", "hello"))
        self.assertFalse(os.path.exists(os.path.join(self.work, "agents")))
        self.assertIsNone(mod.extract(handback("spike:probe", "hello")))

    def test_noop_without_marker(self):
        os.remove(self.marker)
        self.run_hook(handback("security-scan:s4", S4_JSON % "x"))
        self.assertFalse(os.path.exists(os.path.join(self.work, "agents")))

    def test_other_session_ignored(self):
        self.run_hook(handback("security-scan:s4", S4_JSON % "x", session_id="other"))
        self.assertFalse(os.path.exists(os.path.join(self.work, "agents")))

    def test_s4_json_captured(self):
        self.run_hook(handback("security-scan:s4", S4_JSON % "x"))
        r = self.rec()
        self.assertEqual(r["status"], "ok")
        self.assertEqual(len(r["result"]["candidates"]), 1)
        self.assertEqual(r["type"], "security-scan:s4")

    def test_unparsed_reply(self):
        self.run_hook(handback("security-scan:s4", "just prose"))
        r = self.rec()
        self.assertEqual(r["status"], "unparsed")
        self.assertIsNone(r["result"])
        self.assertEqual(r["text"], "just prose")

    def test_input_not_read(self):
        self.run_hook(handback("security-scan:s6", "INPUT NOT READ: /tmp/x.json"))
        self.assertEqual(self.rec()["status"], "input-not-read")

    def test_injection_lines_kept(self):
        self.run_hook(handback("security-scan:s4", "INJECTION: a/b.py:12\n" + S4_JSON % "x"))
        self.assertEqual(self.rec()["injection"], ["a/b.py:12"])

    def test_credential_masked(self):
        self.run_hook(handback("security-scan:s4", S4_JSON % ('API_KEY = \\"%s\\"' % LIVE)))
        cand = self.rec()["result"]["candidates"][0]
        self.assertIn("[REDACTED]", cand["evidence"])
        self.assertTrue(cand["masked"])
        with open(self.path(), encoding="utf-8") as f:
            self.assertNotIn(LIVE, f.read())

    def test_s6_verdict_ok(self):
        self.run_hook(handback("security-scan:s6", "VERDICT: confirmed\nCVSS: 7.5"))
        r = self.rec()
        self.assertEqual((r["status"], r["result"]), ("ok", None))
        self.assertIn("VERDICT:", r["text"])

    def test_stop_records_transcript_and_fallback(self):
        stop = sample("subagentstop.json", agent_type="security-scan:s10", session_id=SID)
        self.run_hook(stop)
        self.assertTrue(self.rec()["transcript_path"].endswith(".jsonl"))
        self.assertEqual(self.rec()["description"], "Read BENCHMARK.md first line")
        stop["last_assistant_message"] = "VERIFIED"
        self.run_hook(stop)
        self.assertEqual(self.rec()["status"], "ok")
        self.run_hook(handback("security-scan:s10", "REJECTED: no"))
        stop["last_assistant_message"] = "VERIFIED"
        self.run_hook(stop)
        self.assertEqual(self.rec()["text"], "REJECTED: no")

    def test_never_rewrites_report(self):
        for p in (handback("security-scan:s4", "x"), sample("subagentstop.json"),
                  sample("posttooluse-agent-async.json"), sample("posttooluse-read-in-subagent.json")):
            self.run_hook(p)

    def test_null_marker_session_acts(self):
        with open(self.marker, "w", encoding="utf-8") as f:
            json.dump({"work_dir": self.work, "session_id": None}, f)
        self.run_hook(handback("security-scan:s4", S4_JSON % "x", session_id="whatever"))
        self.assertEqual(self.rec()["status"], "ok")

    def test_description_masked(self):
        stop = sample("subagentstop.json", agent_type="security-scan:s10", session_id=SID)
        stop["background_tasks"][0]["description"] = "check API_KEY = \"%s\"" % LIVE
        self.run_hook(stop)
        with open(self.path(), encoding="utf-8") as f:
            self.assertNotIn(LIVE, f.read())
        self.assertTrue(self.rec()["masked"])

    def test_masked_flag_on_record(self):
        self.run_hook(handback("security-scan:s6", "VERDICT: x\nAPI_KEY = \"%s\"" % LIVE))
        self.assertTrue(self.rec()["masked"])
        body = '{"candidates": [], "held_back": "API_KEY = \\"%s\\"", "%s": 1}' % (LIVE, LIVE)
        self.run_hook(handback("security-scan:s4", "```json\n" + body + "\n```"))
        r = self.rec()
        self.assertTrue(r["masked"])
        self.assertNotIn(LIVE, json.dumps(r))
        self.run_hook(handback("security-scan:s4", S4_JSON % "x"))
        self.assertTrue(self.rec()["masked"])

    def test_ref_with_sensitive_path_not_masked(self):
        cand = {"file": "app/secrets.py", "sink_ref": "app/secrets.py:42",
                "description": "API_KEY = \"%s\"" % LIVE}
        body = json.dumps({"candidates": [cand], "held_back": ""})
        self.run_hook(handback("security-scan:s4", "```json" + chr(10) + body + chr(10) + "```"))
        c = self.rec()["result"]["candidates"][0]
        self.assertEqual((c["file"], c["sink_ref"]), ("app/secrets.py", "app/secrets.py:42"))
        self.assertIn("[REDACTED]", c["description"])
        self.assertTrue(c["masked"])

    def test_structural_correction_kept(self):
        kept = ['CORRECTED: sink_ref: cites line 40 -> "app/secrets.py:42"',
                'CORRECTED: secret_hash8: the lead hashes differently -> "a1b2c3d4"']  # the field name alone trips the masker
        masked = ["REJECTED: the key %s is a test key" % LIVE,
                  'CORRECTED: description: misses the key -> "reads %s at startup"' % LIVE]
        prose = 'CORRECTED: file: the %s key sits in -> "app/secrets.py"' % LIVE
        text = "\n".join(["ID: a"] + kept + ["ID: b"] + masked + ["ID: c", prose]) + "\n"
        self.run_hook(handback("security-scan:s10", text))
        r = self.rec()
        lines = r["text"].splitlines()
        for line in kept:
            self.assertIn(line, lines)
        for line in masked:
            self.assertNotIn(line, lines)
        # a structural line's prose is still masked; its field and JSON value are not
        self.assertIn('CORRECTED: file: the [REDACTED] key sits in -> "app/secrets.py"', lines)
        self.assertNotIn(LIVE, json.dumps(r))
        self.assertTrue(r["masked"])

    def test_json_reply_text_never_holds_raw_secrets(self):
        pw, body = "hunter2" + "hunter2", "MIIEowIBAAKCAQEA" + "r" * 24
        cand = {"title": "t", "evidence": 'PASSWORD = "%s"' % pw, "notes": "DB_PASSWORD=%s here" % pw,
                "key": "-----BEGIN RSA PRIVATE KEY-----\n%s\n-----END RSA PRIVATE KEY-----\n" % body}
        reply = "INJECTION: a.py:3\n```json\n" + json.dumps({"candidates": [cand], "held_back": ""}) + "\n```"
        for agent, text in (("security-scan:s4", reply), ("security-scan:fix-check", reply),
                            ("security-scan:s4", reply + "\n```json\n{}\n```")):  # two blocks: unparsed
            with self.subTest(agent=agent, parsed=text == reply):
                self.run_hook(handback(agent, text, agent_id=AID))
                r = self.rec()
                dumped = json.dumps(r)
                self.assertNotIn(pw, dumped)
                self.assertNotIn(body, dumped)
                self.assertTrue(r["masked"])
                if text == reply:
                    self.assertEqual(r["text"], "INJECTION: a.py:3\n" + json.dumps(r["result"], indent=2))
                os.remove(self.path())

    def test_corrected_lines_split_prose_from_value(self):
        lines = ['CORRECTED: title: the token: lookup is wrong -> "New title"',
                 'CORRECTED: description: leaks it -> "DB_PASSWORD=hunter22"',
                 'CORRECTED: also_seen_at: adds one -> ["app/secrets.py:3"]',
                 "CORRECTED: description: bad value -> token: hunter22"]
        self.run_hook(handback("security-scan:s10", "ID: a\n" + "\n".join(lines) + "\n"))
        got = self.rec()["text"].splitlines()
        sys.path.insert(0, os.path.join(os.path.dirname(HERE), "skills", "security-scan", "assets"))
        import apply_s10
        self.assertEqual(apply_s10.correction(got[1][len("CORRECTED:"):]), ("title", "New title"))
        self.assertEqual(got[2], 'CORRECTED: description: leaks it -> "DB_PASSWORD=[REDACTED]"')
        self.assertEqual(got[3], lines[2])
        self.assertEqual(got[4], "CORRECTED: description: bad value -> token: [REDACTED]")

    def test_decorated_replies_read_like_bare_ones(self):
        rows = [("s10", "**ID:** a\n**VERIFIED**"), ("s10", "- VERIFIED"), ("s10", "**VERIFIED.**"),
                ("s10", '**CORRECTED:** title: vague -> "New"'), ("s10", "**REJECTED:** unreachable"),
                ("s6", "**VERDICT:** TRUE_POSITIVE (confidence: 8/10) — r"),
                ("s6", "- VERDICT: FALSE_POSITIVE (confidence: 9/10) — r")]
        for agent, row in rows:
            with self.subTest(row=row):
                self.assertEqual(mod.parse("security-scan:" + agent, row + "\n")["status"], "ok")
        # a decorated CORRECTED value is masked by its field's rules, as the bare line's is
        pw = "Zq7" + "mX93" + "kLp2" + "Wv8"
        value = json.dumps("password: |\n    " + pw)
        bare, fancy = (mod.parse("security-scan:s10", "ID: x\n%s code_snippet: wrong lines -> %s\n" % (head, value))
                       for head in ("CORRECTED:", "**CORRECTED:**"))
        self.assertEqual(fancy["text"], bare["text"])
        self.assertNotIn(pw, fancy["text"])
        # a decorated ID: header picks its finding's file rules: code keeps a form lookup the strictest rules mask
        files = {"pyid": {"id": "pyid", "file": "app/v.py"}}
        for header in ("> **ID:** pyid", "`ID`: pyid", "+ ID: pyid", "ID: **pyid**", "**ID:** __pyid__"):
            with self.subTest(header=header):
                out = mod.parse("security-scan:s10", header + '\nCORRECTED: code_snippet: reads it -> '
                                '"password = form_password"\n', files)
                self.assertEqual(out["text"].splitlines()[1],
                                 'CORRECTED: code_snippet: reads it -> "password = form_password"')
        # an ID: line whose id cannot be read drops the previous finding's rules for the strictest
        out = mod.parse("security-scan:s10", 'ID: pyid\nID: **\nCORRECTED: code_snippet: reads it -> '
                        '"password = form_password"\n', files)
        self.assertNotIn("form_password", out["text"])

    def test_corrections_masked_by_their_finding_file(self):
        for sub, body in (("s10", {"findings": [{"id": "envid", "file": ".env"}, {"id": "pyid", "file": "app/v.py"}],
                                   "precheck": [], "ranges": []}),
                          ("s6", [{"id": "s6id", "file": "config/app.yml"}])):
            os.makedirs(os.path.join(self.work, sub))
            with open(os.path.join(self.work, sub, "group-1.json"), "w", encoding="utf-8") as f:
                json.dump(body, f)
        pw = "hunter2" + "hunter2"
        text = ('ID: envid\nCORRECTED: code_snippet: quotes it -> "DB_PASSWORD=%s"\n'
                'ID: pyid\nCORRECTED: code_snippet: reads it -> "password = form_password"\n'
                'ID: other\nCORRECTED: code_snippet: unknown -> "password = form_password"\n'
                'ID: s6id\nCORRECTED: code_snippet: quotes it -> "password: %s extra"\n') % (pw, pw)
        self.run_hook(handback("security-scan:s10", text))
        got = self.rec()["text"].splitlines()
        self.assertEqual(got[1], 'CORRECTED: code_snippet: quotes it -> "DB_PASSWORD=[REDACTED]"')
        self.assertEqual(got[3], 'CORRECTED: code_snippet: reads it -> "password = form_password"')  # code rules
        self.assertEqual(got[5], 'CORRECTED: code_snippet: unknown -> "password = [REDACTED]"')  # strictest rules
        self.assertEqual(got[7], 'CORRECTED: code_snippet: quotes it -> "password: [REDACTED] [REDACTED]"')
        self.assertNotIn(pw, json.dumps(self.rec()))

    def test_snippets_masked_against_the_target_file(self):
        import subprocess
        target, pw = os.path.join(self.tmp.name, "target"), "s3cret" + "Value99"
        os.makedirs(os.path.join(target, "config"))
        src = "db:\n  password: |\n    %s\n  user: app\n" % pw
        for name in ("app.yml", "old.yml"):
            with open(os.path.join(target, "config", name), "w", encoding="utf-8", newline="\n") as f:
                f.write(src)

        def git(*args):
            return subprocess.run(["git", "-C", target, "-c", "user.name=t", "-c", "user.email=t@t"] + list(args),
                                  capture_output=True, text=True, check=True).stdout.strip()
        git("init", "-q")
        git("add", ".")
        git("commit", "-q", "-m", "c1")
        commit = git("rev-parse", "HEAD")
        os.remove(os.path.join(target, "config", "old.yml"))  # gone at HEAD: read from the commit
        with open(os.path.join(self.work, "scan-prep.json"), "w", encoding="utf-8") as f:
            json.dump({"target_path": target}, f)
        cands = [{"file": "config/app.yml", "line_start": 3, "line_end": 3, "code_snippet": "    " + pw, "title": "t"},
                 {"file": "config/old.yml", "commit": commit, "line_start": 2, "line_end": 3, "title": "t",
                  "code_snippet": "  password: |\n    " + pw}]
        body = json.dumps({"candidates": cands, "held_back": ""})
        self.run_hook(handback("security-scan:s4", "```json\n" + body + "\n```"))
        got = [c["code_snippet"] for c in self.rec()["result"]["candidates"]]
        self.assertEqual(got, ["    [REDACTED]", "  password: |\n    [REDACTED]"])
        os.makedirs(os.path.join(self.work, "s10"))
        with open(os.path.join(self.work, "s10", "group-1.json"), "w", encoding="utf-8") as f:
            json.dump({"findings": [dict(cands[0], id="a" * 16)], "precheck": [], "ranges": []}, f)
        self.run_hook(handback("security-scan:s10", 'ID: %s\nCORRECTED: code_snippet: the value -> "%s"\n' % ("a" * 16, pw)))
        self.assertEqual(self.rec()["text"].splitlines()[1], 'CORRECTED: code_snippet: the value -> "[REDACTED]"')
        self.assertNotIn(pw, json.dumps(self.rec()))

    def test_malformed_lists_never_raise(self):
        for bad in ({"candidates": {"a": 1}}, {"candidates": "none"}, {"checks": 5}, {"positive_controls": "x"},
                    {"candidates": [1, "x", None, {"title": "t"}]}, {"checks": [{"record": "x"}, 3]}):
            with self.subTest(bad=bad):
                out = mod.parse("security-scan:s4", "```json\n" + json.dumps(bad) + "\n```", {}, None)
                listed = all(isinstance(bad.get(k, []), list) for k in ("candidates", "checks", "positive_controls"))
                self.assertEqual(out["status"], "ok" if listed else "unparsed")

    def test_masked_flag_counts_file_masking(self):
        target, pw = os.path.join(self.tmp.name, "t2"), "s3cret" + "Value99"
        os.makedirs(target)
        with open(os.path.join(target, "app.yml"), "w", encoding="utf-8", newline="\n") as f:
            f.write("password: |\n  %s\n" % pw)
        with open(os.path.join(self.work, "scan-prep.json"), "w", encoding="utf-8") as f:
            json.dump({"target_path": target}, f)
        read = mod._source_reader(self.work)
        cand = {"file": "app.yml", "line_start": 2, "line_end": 2, "code_snippet": "  " + pw}
        out = mod.parse("security-scan:s4", "```json\n" + json.dumps({"candidates": [cand]}) + "\n```", {}, read)
        self.assertEqual((out["result"]["candidates"][0]["code_snippet"], out["masked"]), ("  [REDACTED]", True))
        old = mod.MAX_SOURCE
        mod.MAX_SOURCE = 10  # a file over the cap is masked on its own
        self.addCleanup(setattr, mod, "MAX_SOURCE", old)
        out = mod.parse("security-scan:s4", "```json\n" + json.dumps({"candidates": [cand]}) + "\n```", {},
                        mod._source_reader(self.work))
        self.assertEqual(out["result"]["candidates"][0]["code_snippet"], "  " + pw)

    # reviewer probes hook_head.py, hookp.py and hook3.py, frozen; S is a made-up value
    S = "Qz7mWp4k" + "Rt9x"

    def leaks(self, data):
        return any(self.S[i:i + 4] in data for i in range(len(self.S) - 3))

    def test_probe_replies_masked_by_their_bundle_file(self):
        s, env, py, yml, cred, mk = self.S, "a" * 16, "b" * 16, "c" * 16, "d" * 16, "e" * 16
        os.makedirs(os.path.join(self.work, "s10"))
        os.makedirs(os.path.join(self.work, "s6"))
        with open(os.path.join(self.work, "s10", "group-1.json"), "w", encoding="utf-8") as f:
            json.dump({"findings": [{"id": env, "file": ".env"}, {"id": py, "file": "app/v.py"},
                                    {"id": cred, "file": ".aws/credentials"}], "precheck": [], "ranges": []}, f)
        with open(os.path.join(self.work, "s6", "group-1.json"), "w", encoding="utf-8") as f:
            json.dump([{"id": yml, "file": "config/app.yml"}, {"id": mk, "file": "Makefile"}], f)
        files = mod._bundle_files(self.work)
        replies = [("s10", 'ID: %s\nCORRECTED: code_snippet: x -> "DB_PASSWORD=%s"\n' % (env, s)),
                   ("s10", 'ID: %s\nCORRECTED: code_snippet: x -> "DB_PASSWORD=correct horse %s"\n' % (env, s)),
                   ("s10", 'ID: %s\nCORRECTED: code_snippet: x -> "password: %s"\n' % (yml, s)),
                   ("s10", 'ID: %s\nCORRECTED: code_snippet: x -> "aws_secret_access_key = %s"\n' % (cred, s)),
                   ("s10", 'ID: %s\nCORRECTED: code_snippet: x -> "DB_PASSWORD ?= %s"\n' % (mk, s)),
                   ("s10", 'ID: %s\nCORRECTED: code_snippet: x -> "password: %s"\n' % ("f" * 16, s)),
                   ("s10", 'CORRECTED: code_snippet: x -> "password %s"\n' % s),
                   ("s10", 'ID: `%s`\nCORRECTED: code_snippet: x -> "DB_PASSWORD=%s"\n' % (env, s)),
                   ("s10", '### ID: %s\nCORRECTED: code_snippet: x -> "DB_PASSWORD=%s"\n' % (env, s)),
                   ("s10", 'ID: %s\nVERIFIED\n**ID:** %s\nCORRECTED: code_snippet: x -> "DB_PASSWORD=%s"\n' % (py, env, s)),
                   ("s10", 'ID: %s\nVERIFIED\n- ID: %s\nCORRECTED: code_snippet: x -> "DB_PASSWORD=%s"\n' % (py, env, s)),
                   ("s10", 'ID: %s\nCORRECTED: description: x -> "the .env sets DB_PASSWORD=%s"\n' % (py, s)),
                   ("s10", 'ID: %s\nCORRECTED: code_snippet: x -> "API_KEY=%s"\n' % (py, s)),
                   ("s10", 'ID: %s\nCORRECTED: code_snippet: x -> "password: %s %s"\n' % ("f" * 16, s, s)),
                   ("s6", 'ID: %s\nVERDICT: TRUE_POSITIVE (confidence: 9/10) - DB_PASSWORD=%s\n' % (env, s))]
        accepted = {12}  # a .py finding's unquoted value is code (an expression) and no target file is readable
        for i, (agent, text) in enumerate(replies):
            leaked = self.leaks(json.dumps(mod.parse("security-scan:" + agent, text, files)))
            with self.subTest(reply=i):
                self.assertEqual(leaked, i in accepted)

    def _probe_target(self, files):
        target = os.path.join(self.tmp.name, "target")
        for rel, text in files.items():
            os.makedirs(os.path.dirname(os.path.join(target, rel)), exist_ok=True)
            with open(os.path.join(target, rel), "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
        with open(os.path.join(self.work, "scan-prep.json"), "w", encoding="utf-8") as f:
            json.dump({"target_path": target}, f)
        return target

    def test_probe_snippets_masked_against_the_target(self):
        import subprocess
        s = self.S
        target = self._probe_target({
            "config/app.yml": "db:\n  password: |\n    %s\n  user: app\n  token:\n    %s\n" % (s, s),
            "app/settings.py": 'API_TOKEN = (\n    "%s"\n)\nSECRET_KEY = os.getenv(\n    "SECRET_KEY", "%s")\n' % (s, s),
            "config/old.yml": "db:\n  password: >-\n    two words %s\n" % s,
            "README.md": "| Name | Value |\n|---|---|\n| DB_PASSWORD | %s |\n" % s})

        def git(*args):
            return subprocess.run(["git", "-C", target, "-c", "user.name=t", "-c", "user.email=t@t"] + list(args),
                                  capture_output=True, text=True, check=True).stdout.strip()
        git("init", "-q")
        git("add", ".")
        git("commit", "-q", "-m", "c1")
        commit = git("rev-parse", "HEAD")
        os.remove(os.path.join(target, "config", "old.yml"))
        read = mod._source_reader(self.work)
        cands = [{"file": "config/app.yml", "line_start": 2, "line_end": 3, "code_snippet": "  password: |\n    " + s},
                 {"file": "config/app.yml", "line_start": 5, "line_end": 6, "code_snippet": "  token:\n    " + s},
                 {"file": "app/settings.py", "line_start": 1, "line_end": 3, "code_snippet": 'API_TOKEN = (\n    "%s"\n)' % s},
                 {"file": "app/settings.py", "line_start": 4, "line_end": 5,
                  "code_snippet": 'SECRET_KEY = os.getenv(\n    "SECRET_KEY", "%s")' % s},
                 {"file": "config/old.yml", "commit": commit, "line_start": 2, "line_end": 3,
                  "code_snippet": "  password: >-\n    two words " + s},
                 {"file": "README.md", "line_start": 3, "line_end": 3, "code_snippet": "| DB_PASSWORD | %s |" % s},
                 {"file": "config/app.yml", "line_start": 1, "line_end": 3, "code_snippet": "    " + s},
                 {"file": "config/app.yml", "line_start": 99, "line_end": 120, "code_snippet": "    " + s},
                 {"file": "../work/scan-prep.json", "line_start": 1, "line_end": 1, "code_snippet": "    " + s},
                 {"file": "config/app.yml", "line_start": 3, "line_end": 3, "code_snippet": "  " + s + "  "}]
        out = mod.parse("security-scan:s4", "```json\n" + json.dumps({"candidates": cands, "held_back": ""}) + "\n```",
                        {}, read)
        for i, c in enumerate(out["result"]["candidates"]):
            with self.subTest(candidate=i):
                # 8: a file outside the target cannot be read, and a bare value line has no key to mask by
                self.assertEqual(self.leaks(c["code_snippet"]), i == 8)
        fc = {"checks": [{"id": "x", "status": "still-present", "record": dict(cands[0])}]}
        out = mod.parse("security-scan:fix-check", "```json\n" + json.dumps(fc) + "\n```", {}, read)
        self.assertFalse(self.leaks(json.dumps(out)))
        os.makedirs(os.path.join(self.work, "s10"))
        with open(os.path.join(self.work, "s10", "group-1.json"), "w", encoding="utf-8") as f:
            json.dump({"findings": [dict(cands[1], id="a" * 16), dict(cands[4], id="b" * 16)], "precheck": [],
                       "ranges": []}, f)
        files = mod._bundle_files(self.work)
        for fid, snip in (("a" * 16, s), ("b" * 16, "    two words " + s)):
            out = mod.parse("security-scan:s10", "ID: %s\nCORRECTED: code_snippet: x -> %s\n" % (fid, json.dumps(snip)),
                            files, read)
            self.assertFalse(self.leaks(json.dumps(out)))

    def test_probe_malformed_shapes_keep_file_masking(self):
        s = self.S
        self._probe_target({"config/app.yml": "db:\n  password: |\n    %s\n" % s})
        read = mod._source_reader(self.work)
        good = {"file": "config/app.yml", "line_start": 3, "line_end": 3, "code_snippet": "    " + s}
        shapes = [{"candidates": None}, {"candidates": [good], "positive_controls": None},
                  {"candidates": [good], "checks": {"x": 1}}, {"candidates": [good, 1, "x", None, [good]]},
                  {"checks": [{"record": [good]}, {"record": None}, 7, {"record": good}]},
                  {"candidates": [{"file": 5, "code_snippet": "    " + s}]},
                  {"candidates": [{"file": "config/app.yml", "code_snippet": ["    " + s]}]},
                  {"candidates": [{"file": "config/app.yml", "commit": 5, "line_start": "3", "line_end": True,
                                   "code_snippet": "    " + s}]},
                  {"candidates": [good], "positive_controls": [1, None, {"code_snippet": "password: " + s, "file": "a.yml"}]},
                  [good], "str", 5, {"candidates": [{"file": "../../etc/passwd", "code_snippet": "x"}]},
                  {"candidates": [{"file": "config/app.yml", "code_snippet": "    " + s + "\n" * 5000}]}]
        accepted = {5}  # a `file` that is no path cannot be read, and a bare value line has no key to mask by
        for i, bad in enumerate(shapes):
            for agent in ("security-scan:s4", "security-scan:fix-check"):
                out = mod.parse(agent, "```json\n" + json.dumps(bad) + "\n```", {}, read)
                with self.subTest(shape=i, agent=agent):
                    self.assertEqual(self.leaks(json.dumps(out)), i in accepted)
                    listed = isinstance(bad, dict) and all(isinstance(bad.get(k, []), list)
                                                           for k in ("candidates", "checks", "positive_controls"))
                    self.assertEqual(out["status"], "ok" if listed else "unparsed")

    def test_probe_deep_nesting(self):
        raw = "```json\n" + "[" * 5000 + "]" * 5000 + "\n```"
        self.assertEqual(mod.parse("security-scan:s4", raw, {}, None)["status"], "unparsed")
        self.run_hook(handback("security-scan:s4", raw))  # the capture is still written
        self.assertEqual(self.rec()["status"], "unparsed")

    def test_record_masked_by_file_masking_alone(self):
        s = self.S
        self._probe_target({"config/app.yml": "db:\n  password: |\n    %s\n" % s})
        cand = {"file": "config/app.yml", "line_start": 3, "line_end": 3, "code_snippet": "    " + s}
        out = mod.parse("security-scan:s4", "```json\n" + json.dumps({"candidates": [cand, {"title": "t"}]}) + "\n```",
                        {}, mod._source_reader(self.work))
        self.assertEqual([c.get("masked", False) for c in out["result"]["candidates"]], [True, False])

    def test_size_checked_before_reading(self):
        self._probe_target({"app.yml": "password: |\n  x\n"})
        old = mod.MAX_SOURCE
        mod.MAX_SOURCE = 10
        self.addCleanup(setattr, mod, "MAX_SOURCE", old)
        import check_snippets_match_source as chk
        with mock.patch.object(chk, "_read_source", side_effect=AssertionError("read a file over the cap")):
            self.assertIsNone(mod._source_reader(self.work)("app.yml"))

    def test_non_string_commit_read_as_no_commit(self):
        s = self.S
        self._probe_target({"config/app.yml": "db:\n  password: |\n    %s\n" % s})
        read = mod._source_reader(self.work)
        for commit in (["x"], {"a": 1}):
            cand = {"file": "config/app.yml", "commit": commit, "line_start": 3, "line_end": 3, "code_snippet": "    " + s}
            out = mod.parse("security-scan:s4", "```json\n" + json.dumps({"candidates": [cand]}) + "\n```", {}, read)
            with self.subTest(commit=commit):
                self.assertEqual(out["status"], "ok")
                self.assertFalse(self.leaks(json.dumps(out)))

    def test_nested_snippet_strings_masked(self):
        s = self.S
        self._probe_target({"config/app.yml": "db:\n  password: |\n    %s\n" % s})
        rec = {"file": "config/app.yml", "line_start": 3, "line_end": 3,
               "code_snippet": [["    " + s], {"a": "    " + s, "b": [{"c": "    " + s}]}, 5]}
        self.assertEqual(mod._mask_snippets(rec, mod._source_reader(self.work)), 1)
        self.assertEqual(rec["code_snippet"], [["    [REDACTED]"], {"a": "    [REDACTED]", "b": [{"c": "    [REDACTED]"}]}, 5])

    def test_probe_value_under_an_if_colon_masked(self):
        s = self.S
        target = self._probe_target({"app/settings.py": 'import os\n\nif not settings.SECRET_KEY:\n    settings.SECRET_KEY = "%s"\n' % s})
        import check_snippets_match_source as chk
        for snip, lo, hi in (('if not settings.SECRET_KEY:\n    settings.SECRET_KEY = "%s"' % s, 3, 4),
                             ('settings.SECRET_KEY = "%s"' % s, 4, 4)):
            f = {"id": "F1", "file": "app/settings.py", "line_start": lo, "line_end": hi, "code_snippet": snip,
                 "source_ref": "app/settings.py:4", "sink_ref": "app/settings.py:4", "title": "t", "description": "d"}
            problems = []
            chk.check_finding(f, target, problems)
            out = mod.parse("security-scan:s4", "```json\n" + json.dumps({"candidates": [f]}) + "\n```", {},
                            mod._source_reader(self.work))
            with self.subTest(lines=(lo, hi)):
                self.assertEqual(len(problems), 1)  # the raw snippet holds an unredacted credential
                self.assertFalse(self.leaks(json.dumps(out)))

    def test_hook_command_falls_back_to_python3(self):
        with open(os.path.join(os.path.dirname(HERE), "hooks", "hooks.json"), encoding="utf-8") as f:
            hooks = json.load(f)["hooks"]
        script = '-I "${CLAUDE_PLUGIN_ROOT}/hooks/capture.py"'
        commands = [h["command"] for event in hooks.values() for entry in event for h in entry["hooks"]]
        self.assertEqual(sorted(hooks), ["PreToolUse", "SubagentStop"])
        self.assertEqual(commands, ["python %s || python3 %s" % (script, script)] * 2)

    def test_hook_process_keeps_utf8_text(self):
        home = os.path.join(self.tmp.name, "home")
        os.makedirs(os.path.join(home, ".claude", "security-scan"))
        with open(os.path.join(home, ".claude", "security-scan", "active-run.json"), "w", encoding="utf-8") as f:
            json.dump({"work_dir": self.work, "session_id": SID}, f)
        text = "VERDICT: TRUE_POSITIVE (confidence: 8/10) — the ”café” route\n"
        raw = json.dumps(handback("security-scan:s6", text), ensure_ascii=False).encode("utf-8")
        script = os.path.join(os.path.dirname(HERE), "hooks", "capture.py")
        p = subprocess.run([sys.executable, "-I", script], input=raw, capture_output=True,
                           env=dict(os.environ, HOME=home, USERPROFILE=home))
        self.assertEqual((p.returncode, p.stdout), (0, b""))
        self.assertFalse(os.path.exists(os.path.join(self.work, "hook-errors.log")))
        self.assertEqual(self.rec()["text"], text)

    def test_never_raises(self):
        self.run_hook("not json {{{")
        self.run_hook("[]")
        self.run_hook(handback("security-scan:s4", "x", agent_id="../evil"))
        self.assertTrue(os.path.exists(os.path.join(self.work, "hook-errors.log")))
        self.assertEqual(os.listdir(self.work), ["hook-errors.log"])
        self.assertFalse(os.path.exists(os.path.join(self.work, "evil.json")))


if __name__ == "__main__":
    unittest.main()
