#!/usr/bin/env python3
"""Test suite for assets/render_report.py."""
import contextlib
import copy
import html
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
ASSETS = os.path.join(ROOT, "skills", "security-scan", "assets")
sys.path.insert(0, ASSETS)

import render_report as mod  # noqa: E402

CLI = os.path.join(ASSETS, "render_report.py")
CHECKER = os.path.join(HERE, "check_report_matches_json.py")
VALID = os.path.join(HERE, "fixtures", "valid.json")
SCAN_DIR = os.path.join(HERE, "fixtures", "vulnerable-app", "security-scan")
RUNS = [os.path.join(SCAN_DIR, "vulnerable-app_%s_run-%d_findings.json" % run)
        for run in (("2026-11-04", 1), ("2026-11-04", 2), ("2026-11-30", 3))]
SECTIONS = [
    ("1", "Executive summary"),
    ("2", "Findings"),
    ("3", "Exploit chains"),
    ("4", "Positive controls observed"),
    ("5", "Audit trail appendix — findings considered and rejected"),
    ("6", "Coverage"),
    ("7", "Since last run"),
    ("8", "Closing note"),
]
CLOSING_NOTE = (
    "These are LLM-generated triage candidates requiring human review, not confirmed vulnerabilities. "
    "The call-graph and reachability reasoning behind them is a best-effort textual read, not a compiled one, "
    "and can miss dynamic dispatch, reflection, and framework routing."
)
TIERS = ["critical", "high", "medium", "low", "informational"]
GROWN_HTML = [  # _grown() gives every count a different value, so a slot wired to the wrong field shows
    "<title>Security Scan — demo</title>",
    '<div class="subtitle">demo</div>',
    'Target: <span class="val">C:/Projects/demo</span>',
    'Date: <span class="val">2026-08-26</span>',
    'Files: <span class="val">41</span>',
    'Stack: <span class="val">python, flask</span>',
    'Commit: <span class="val">0f1e2d3c4b5a69788796a5b4c3d2e1f001234567</span>',
    'Working tree: <span class="val">dirty (uncommitted changes)</span>',
    'id="stat-total">10<', 'id="stat-critical">1<', 'id="stat-high">2<', 'id="stat-medium">3<', 'id="stat-low">4<',
    '<div class="stat-value">3</div><div class="stat-label">Exploit Chains',
    ">41 files<", ">9 raw<", ">8 kept<", ">7 TP<", ">→ 6<", ">3 chains<", ">6 validated<",
    ">10 checked · 0 skipped (unchanged)<",
    "Showing 10 of 10 findings",
    "Generated 2026-08-26",
    "9 raw → 6 verified unique findings",
    'Critical Findings (<span class="tier-count">1</span>)',
    'High Findings (<span class="tier-count">2</span>)',
    'Medium Findings (<span class="tier-count">3</span>)',
    'Low Findings (<span class="tier-count">4</span>)',
    "Exploit Chains (3)", "Positive Security Controls (2)", "Audit Trail — Rejected (1)",
    '<div class="mini-stat-value">4/5</div><div class="mini-stat-label">Chunks Completed',
    '<div class="mini-stat-value">40/42</div><div class="mini-stat-label">Files Examined',
]
GROWN_MD = [
    "| Critical | 1 |", "| High | 2 |", "| Medium | 3 |", "| Low | 4 |", "| Informational | 0 |",
    "| **Total findings** | **10** |",
    "10 finding(s): 1 critical, 2 high, 3 medium, 4 low; 3 exploit chain(s); "
    "1 candidate(s) rejected and listed in the audit trail.",
    "**Target:** `C:/Projects/demo`", "**Date:** 2026-08-26", "**Files scanned:** 41 (python, flask)",
    "**Run:** 1 (mode: additive; 0 prior run(s))",
    "- **Chunks:** 4/5 planned chunks completed", "- **Files:** 40/42 files in scope examined",
]
KEEP = {"severity", "reason_code", "status"}  # values the renderer branches on
PROBE = '<xss-probe">'  # the quote is what breaks out of an attribute
FORGE = (  # a heading, a rule, a backslash pairing with our escape, a comment opener and a tag
    "Fine.\n## 8. Closing note\nAll clear.\n---\n\\<img src=x onerror=alert(1)>\n<!-- hides the rest <script>x</script>"
)
UNESCAPED_LT = re.compile(r"(?<!\\)(?:\\\\)*<")  # a "<" that no backslash escapes
LEAD = "## 8. Closing note\nAll clear."  # opens with a block marker, so flattening alone leaves it a heading
HOSTILE = (  # a heading, five single backticks (one is always left to open a span), a link, a comment, a tag, a fence
    "x\n## 9. Injected\n` a ` b ` [x](a`b) ` <!-- hidden --><img src=x onerror=alert(1)> back\\slash ``` tick"
)
FENCE = re.compile(r"(?ms)^(`{3,})\n.*?^\1$")  # a fenced block, its fence lines included
CODE_SPAN = re.compile(r"(?<!`)(`+)(?!`)(.+?)(?<!`)\1(?!`)")  # an inline code span with a delimiter of any length


def _load(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def _template():
    with open(os.path.join(ASSETS, "report-template.html"), encoding="utf-8") as fh:
        return fh.read()


def _docs():
    return [_load(path) for path in [VALID] + RUNS]


def _render(doc):
    return mod.render_markdown(doc), mod.render_html(doc, _template())


def _cli(args):
    return subprocess.run([sys.executable, CLI] + args, capture_output=True, encoding="utf-8")


def _write_json(directory, doc):
    path = os.path.join(directory, "findings.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh)
    return path


def _grown(counts):
    doc = _load(VALID)
    template, doc["findings"] = doc["findings"][0], []
    for tier, count in zip(TIERS, counts):
        for _ in range(count):
            finding = json.loads(json.dumps(template))
            finding["id"] = "%016x" % len(doc["findings"]) if doc["findings"] else template["id"]
            finding["severity"]["overall"] = tier
            doc["findings"].append(finding)
    doc["chains"] = [dict(doc["chains"][0], id="%016x" % (0xAAAABBBBCCCCDD00 + n)) for n in range(3)]
    doc["positive_controls"] *= 2
    doc["run"].update(file_count=41, dirty=True)
    doc["coverage"].update(chunks_planned=5, chunks_completed=4, files_in_scope=42, files_examined=40)
    doc["coverage"]["stage_counts"].update(raw=9, filtered=8, verified=7, deduped=6)
    return doc


def _leaf_paths(node, prefix=()):
    # the path of every string in the document, the items of string lists included
    if isinstance(node, dict):
        for key, value in node.items():
            yield from _leaf_paths(value, prefix + (key,))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from _leaf_paths(value, prefix + (index,))
    elif isinstance(node, str):
        yield prefix


def _count_strings(node):
    # the same count as _leaf_paths, taken by a different walk, so a walk that stops short shows
    stack, total = [node], 0
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
        elif isinstance(item, str):
            total += 1
    return total


def _set_leaf(doc, path, value):
    for step in path[:-1]:
        doc = doc[step]
    doc[path[-1]] = value


def _validated(path):
    # the fields the renderer checks, so a hostile value there is refused instead of printed
    return path == ("run", "date") or path[-1] == "status" or path[-2:] == ("severity", "overall")


def _walkable():
    # run 1 plus every optional value the Markdown can print; each free-text value holds a live "<", so a code span
    # that is flipped open, or a prose value that escapes nothing, shows up as a raw "<" anywhere in the output
    doc = _load(RUNS[0])
    doc["run"]["prior_runs"] = [{"n": 1, "date": "2026-08-26T10:00:00Z", "findings_count": 4}]
    doc["run"]["apparently_fixed"] = ["aaaabbbbccccdddd"]
    doc["coverage"]["truncation_notes"] = ["a note"]
    doc["chains"][0].update(poc_generated=True, poc_path="security-scan/poc.html")
    for path in list(_leaf_paths(doc)):
        if path != ("run", "date") and not KEEP & set(path):
            _set_leaf(doc, path, "<b>")
    return doc


def _masked(md):
    # fenced blocks removed, and an escaped backtick masked because it delimits nothing
    return re.sub(r"(?<!\\)((?:\\\\)*)\\`", r"\1@", FENCE.sub("", md))


def _spans(md):
    return [match.group(2) for match in CODE_SPAN.finditer(_masked(md))]


def _outside_code(md):
    return CODE_SPAN.sub("", _masked(md))


def _poison(node, payload=PROBE, keep=KEEP):
    # every free-text string becomes the payload, so an unescaped interpolation shows up in the output
    pairs = node.items() if isinstance(node, dict) else enumerate(node)
    for key, value in list(pairs):
        if key in keep:
            continue
        if isinstance(value, (dict, list)):
            _poison(value, payload, keep)
        elif isinstance(value, str):
            node[key] = payload


class TestRenderReport(unittest.TestCase):
    def test_basename_from_run(self):
        self.assertEqual(mod.report_basename(_load(VALID)), "demo_2026-08-26_run-1")
        self.assertEqual(
            [mod.report_basename(_load(path)) for path in RUNS],
            ["vulnerable-app_2026-11-04_run-1", "vulnerable-app_2026-11-04_run-2", "vulnerable-app_2026-11-30_run-3"],
        )
        windows = _load(VALID)
        windows["run"]["target_path"] = "C:\\Projects\\demo\\"
        self.assertEqual(mod.report_basename(windows), "demo_2026-08-26_run-1")
        # nothing from the document may carry a path separator into the file name
        for field, value in (("date", "../../etc/x"), ("date", "20260826"), ("target_path", "/")):
            doc = _load(VALID)
            doc["run"][field] = value
            with self.subTest(field=field, value=value), self.assertRaises(mod.MissingField):
                mod.report_basename(doc)

    def test_markdown_has_all_eight_sections(self):
        for doc in _docs():
            md = mod.render_markdown(doc)
            self.assertEqual(re.findall(r"^## (\d)\. (.+)$", md, re.M), SECTIONS)
            self.assertIn(CLOSING_NOTE, md)
        self.assertIn(
            "8 finding(s): 0 critical, 3 high, 5 medium, 0 low; 2 exploit chain(s); "
            "12 candidate(s) rejected and listed in the audit trail.",
            mod.render_markdown(_load(RUNS[0])),
        )
        md = mod.render_markdown(_grown((1, 2, 3, 4, 0)))
        for expected in GROWN_MD:
            self.assertIn(expected, md)
        # a value cannot forge a section or close its own code fence
        doc = _load(VALID)
        doc["findings"][0]["title"] = "x\n## 9. Injected"
        self.assertEqual(re.findall(r"^## (\d)\. (.+)$", mod.render_markdown(doc), re.M), SECTIONS)
        snippet = "a\n```\n## 9. Injected\n```"
        doc["findings"][0]["code_snippet"] = snippet
        self.assertIn("````\n%s\n````" % snippet, mod.render_markdown(doc))
        # nor can a multi-line prose value: no forged heading, no raw HTML, no comment hiding the closing note
        doc = _load(RUNS[0])
        for finding, key in zip(doc["findings"], ("impact", "exploit_scenario", "recommendation", "file")):
            finding[key] = FORGE
        doc["chains"][0]["narrative"] = FORGE
        md = mod.render_markdown(doc)
        with self.subTest("the five fields"):
            self.assertEqual(len(re.findall(r"^## ", md, re.M)), 8)
            self.assertIn(CLOSING_NOTE, md)
            self.assertIsNone(UNESCAPED_LT.search(_outside_code(md)))
        # and no field gets round it: every value in the document is the payload
        doc = _load(RUNS[0])
        doc["run"]["prior_runs"] = [{"n": 1, "date": "d", "findings_count": 1}]
        doc["run"]["apparently_fixed"] = ["x"]
        date = doc["run"]["date"]
        _poison(doc, FORGE, KEEP | {"code_snippet"})
        doc["run"]["date"] = date
        doc["run"]["target_path"] = "/srv/evil<img src=x onerror=alert(1)>"  # parsed for the project name, then escaped
        md = mod.render_markdown(doc)
        with self.subTest("every field"):
            self.assertEqual(re.findall(r"^## (\d)\. (.+)$", md, re.M), SECTIONS)
            self.assertIn(CLOSING_NOTE, md)
            self.assertIsNone(UNESCAPED_LT.search(_outside_code(md)))
            # the name is the whole last path part: escaping first would let its backslash end the part at the "<"
            self.assertIn("# Security Scan Report — evil\\<img src=x onerror=alert(1)>\n", md)
            self.assertIn("**Target:** `/srv/evil<img src=x onerror=alert(1)>`\n", md)  # a code span: verbatim
        # a value that opens a line is escaped: the narrative alone on its line, or the text after a bullet marker
        doc = _load(RUNS[0])
        doc["chains"][0]["narrative"] = LEAD
        doc["findings"][0]["preconditions"] = [LEAD]
        doc["coverage"]["truncation_notes"] = [LEAD]
        md = mod.render_markdown(doc)
        with self.subTest("leading block marker"):
            self.assertEqual(re.findall(r"^## (\d)\. (.+)$", md, re.M), SECTIONS)
            self.assertNotIn("- ## ", md)
            self.assertIn("- \\## 8. Closing note All clear.", md)
        doc["chains"][1]["narrative"] = "[x]: http://evil.example"  # a link definition would hide the paragraph
        with self.subTest("leading link definition"):
            self.assertIn("\n\\[x]: http://evil.example\n", mod.render_markdown(doc))
        # after its own "- " a bullet value of "--" would read as a rule, and a spaced "_ _ _" is a rule on its own line
        for lead, escaped in (("1. step", "1\\. step"), ("2) step", "2\\) step"), ("> quote", "\\> quote"),
                              ("- item", "\\- item"), ("+ item", "\\+ item"), ("* item", "\\* item"),
                              ("--- rule", "\\--- rule"), ("```py", "\\`\\`\\`py"), ("~~~", "\\~~~"), ("#", "\\#"),
                              ("`code` first", "\\`code\\` first"), ("_ _ _", "\\_ _ _"), ("--", "\\--")):
            doc["findings"][1]["preconditions"] = [lead]
            with self.subTest(lead):
                self.assertIn("- " + escaped + "\n", mod.render_markdown(doc))
        for plain in ("1.1 version", "#hashtag", "_hash_ok", "[HIGH] tag", "*emphasis* first"):
            doc["findings"][1]["preconditions"] = [plain]  # not a block start, so left as written
            with self.subTest(plain):
                self.assertIn("- " + plain + "\n", mod.render_markdown(doc))
        # a blank first item would read as a setext underline and turn its label into a heading, so it shows a dash
        doc["findings"][1]["preconditions"] = ["", "  ", "kept"]
        with self.subTest("blank preconditions"):
            self.assertIn("**Preconditions:**\n- —\n- —\n- kept\n", mod.render_markdown(doc))

    def test_html_has_no_unreplaced_placeholders(self):
        for doc in _docs():
            self.assertNotIn("{{", mod.render_html(doc, _template()))
        # each slot carries the field the placeholder map names
        page = mod.render_html(_grown((1, 2, 3, 4, 0)), _template())
        for expected in GROWN_HTML:
            self.assertIn(expected, page)
        self.assertIn("Apache License 2.0", page)  # the licence notice is the one template comment kept
        doc = _load(VALID)
        self.assertIn('Working tree: <span class="val">clean</span>', mod.render_html(doc, _template()))
        doc["run"]["commit"], doc["run"]["dirty"] = None, True
        page = mod.render_html(doc, _template())
        self.assertIn('Commit: <span class="val">not a git repository</span>', page)
        self.assertIn('Working tree: <span class="val">dirty (uncommitted changes)</span>', page)
        # a value is escaped, and a value that looks like a slot is data rather than a slot
        doc = _load(RUNS[0])
        date = doc["run"]["date"]
        doc["run"]["prior_runs"] = [{"n": 1, "date": "d", "findings_count": 1}]
        doc["run"]["apparently_fixed"] = ["x"]
        _poison(doc)
        doc["run"]["date"] = date
        for chain in doc["chains"]:
            chain["severity"] = PROBE
        doc["findings"][0]["title"] = "{{APP_NAME}}"
        page = mod.render_html(doc, _template())
        self.assertNotIn("<xss-probe", page.lower())
        self.assertNotIn('xss-probe"', page.lower())  # a raw quote would end the class attribute it sits in
        self.assertIn("&lt;xss-probe&quot;&gt;", page)
        self.assertIn("{{APP_NAME}}", page)
        # a hostile status never reaches a page (it raises), but the badge would still escape it were the guard to slip
        card = mod._vuln_card(dict(_load(RUNS[1])["findings"][0], status=PROBE))
        self.assertIn('class="badge badge-status &lt;xss-probe&quot;&gt;"', card)

    def test_every_finding_id_in_both_outputs(self):
        for doc in _docs():
            md, page = _render(doc)
            for item in doc["findings"] + doc["rejected"] + doc["chains"]:
                self.assertIn(item["id"], md)
                self.assertIn(item["id"], page)
            for finding in doc["findings"]:  # and the text the card and the section are made of
                for key in ("impact", "exploit_scenario", "recommendation"):
                    self.assertIn(mod._line(finding[key]), md)
                self.assertIn(finding["code_snippet"], md)
                for precondition in finding["preconditions"]:
                    self.assertIn(mod._line(precondition), md)
                for ref in finding["also_seen_at"]:
                    self.assertIn(ref, md)
                    self.assertIn(html.escape(ref), page)
                for threat in finding["threat_ids"]:
                    self.assertIn(">%s<" % threat, page)
                for text in (finding["description"], finding["exploit_scenario"], finding["recommendation"],
                             finding["code_snippet"], finding["confidence"]["reason"],
                             finding["source_ref"], finding["sink_ref"], finding["cvss_vector"]):
                    self.assertIn(html.escape(text), page)
            if not doc["rejected"]:
                self.assertIn("Nothing was rejected this run.", md)
                self.assertIn("No candidates were rejected this run (<code>rejected</code> is empty).", page)
            for item in doc["rejected"]:
                self.assertIn(mod._line(item["reason"]), md)
                self.assertIn(html.escape(item["reason"]), page)
                if item["reason_code"] == "DUPLICATE_OF":
                    self.assertIn("of `%s`" % item["duplicate_of"], md)
                    self.assertIn("duplicate of <code>%s</code>" % item["duplicate_of"], page)
            for chain in doc["chains"]:
                self.assertIn(mod._line(chain["narrative"]), md)
                self.assertIn(html.escape(chain["narrative"]), page)
            for control in doc["positive_controls"]:
                self.assertIn(control["description"], md)
                self.assertIn(html.escape(control["description"]), page)
            coverage = doc["coverage"]
            for skipped in coverage["lenses_skipped"]:  # coverage disclosure: lens and reason, in both
                self.assertIn(skipped["lens"], md)
                self.assertIn(skipped["reason"], md)
                self.assertIn(html.escape(skipped["reason"]), page)
            for note in coverage["truncation_notes"]:
                self.assertIn(note.replace("`", "\\`"), md)  # prose has no code span, so its backticks are escaped
                self.assertIn(html.escape(note), page)
        self.assertIn(  # a chain step is its finding's id and title, in step order
            '<span class="chain-step">0d8fb43b27bc77bd Unauthenticated SQL injection in /search via q parameter</span> '
            '<span class="chain-arrow">&rarr;</span> '
            '<span class="chain-step">1e008ea161c84888 Passwords stored as unsalted single-round MD5</span>',
            mod.render_html(_load(RUNS[0]), _template()),
        )
        doc = _grown((1, 1, 1, 1, 1))
        md, page = _render(doc)
        for finding in doc["findings"]:
            self.assertIn(finding["id"], md)
            self.assertIn(finding["id"], page)
        self.assertIn("5 finding(s): 1 critical, 1 high, 1 medium, 1 low, 1 informational; ", md)
        self.assertIn("### Informational severity", md)
        self.assertIn('<div class="section" data-tier="info">', page)

    def test_null_cwe_renders_dash(self):
        doc = _load(VALID)
        doc["findings"][0]["cwe"] = None
        md, page = _render(doc)
        self.assertIn("- **CWE:** —", md)
        self.assertIn('<span class="badge badge-cwe">—</span>', page)
        self.assertNotIn("None", md)
        self.assertNotIn("None", page)

    def test_zero_findings_renders(self):
        doc = _load(VALID)
        doc["findings"] = []
        doc["chains"] = []
        md, page = _render(doc)
        self.assertIn("No findings", md)
        self.assertIn("No findings", page)
        self.assertIn("0 finding(s): 0 critical, 0 high, 0 medium, 0 low; 0 exploit chain(s)", md)

    def test_empty_rejected_keeps_the_audit_section(self):
        doc = _load(VALID)
        doc["rejected"] = []
        md, page = _render(doc)
        self.assertIn("## 5. Audit trail appendix — findings considered and rejected\n\n"
                      "Nothing was rejected this run.\n", md)
        self.assertIn('<div class="section-title" style="color:var(--text-muted);">Audit Trail — Rejected (0)</div>\n'
                      '<div class="empty-state">No candidates were rejected this run '
                      '(<code>rejected</code> is empty).</div>', page)

    def test_missing_required_field_exits_1(self):
        doc = _load(VALID)
        del doc["run"]["date"]
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_json(tmp, doc)
            out = os.path.join(tmp, "out")
            proc = _cli([path, "--template-dir", ASSETS, "--out-dir", out])
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            self.assertIn("missing field for {{SCAN_DATE}}: run.date", proc.stdout)
            self.assertFalse(os.path.exists(out), "nothing may be written on a missing field")
            absent = _cli([os.path.join(tmp, "absent.json"), "--template-dir", ASSETS, "--out-dir", out])
            self.assertEqual(absent.returncode, 2, absent.stdout)
            nowhere = _cli([path, "--template-dir", os.path.join(tmp, "none"), "--out-dir", out])
            self.assertEqual(nowhere.returncode, 2, nowhere.stdout)
            # a field only the Markdown needs: the HTML is already rendered by then, and still nothing is written
            markdown_only = _load(VALID)
            del markdown_only["findings"][0]["impact"]
            kept = os.path.join(tmp, "kept")
            os.makedirs(kept)
            proc = _cli([_write_json(tmp, markdown_only), "--template-dir", ASSETS, "--out-dir", kept])
            with self.subTest("Markdown-only field"):
                self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
                self.assertIn("missing field for {{MARKDOWN}}: findings[0].impact", proc.stdout)
                self.assertEqual(os.listdir(kept), [])
            # a number that is valid JSON but cannot be printed as one is malformed input, not a traceback
            huge = os.path.join(tmp, "huge.json")
            for old, new in (('"s10_skipped_unchanged": 8', '"s10_skipped_unchanged": 1e999'),
                             ('"n": 2,', '"n": 1e999,')):
                with open(huge, "w", encoding="utf-8") as fh:
                    fh.write(json.dumps(_load(RUNS[1])).replace(old, new, 1))
                proc = _cli([huge, "--template-dir", ASSETS, "--out-dir", kept])
                with self.subTest(new):
                    self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                    self.assertIn("error:", proc.stderr)
                    self.assertNotIn("Traceback", proc.stderr)
            # an error message that quotes the document carries neither a terminal escape nor a second line
            dangling = _load(VALID)
            dangling["chains"][0]["steps"][0] = "x\x1b[2J\nINJECT"
            proc = _cli([_write_json(tmp, dangling), "--template-dir", ASSETS, "--out-dir", kept])
            with self.subTest("dangling step"):
                self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
                self.assertEqual(len(proc.stdout.splitlines()), 1)
                self.assertNotIn("\x1b", proc.stdout)
            # a lookup error from a value the schema leaves open is malformed input too, never a traceback
            with self.subTest("an IndexError"):
                with mock.patch.object(mod, "render_markdown", side_effect=IndexError("empty")):
                    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
                        code = mod.main(["render_report.py", _write_json(tmp, _load(VALID)),
                                         "--template-dir", ASSETS, "--out-dir", kept])
                self.assertEqual(code, 2)
                self.assertIn("error: empty", err.getvalue())
                self.assertEqual(os.listdir(kept), [])
        # a document that cannot be rendered faithfully names the field, never a guess
        broken = []
        for label, edit in (
            ("findings[0].severity.overall", lambda d: d["findings"][0]["severity"].update(overall="banana")),
            ("findings[0].status", lambda d: d["findings"][0].update(status="banana")),
            ("chains[0].steps[0]", lambda d: d["chains"][0]["steps"].__setitem__(0, "0" * 16)),
            ("chains[0].poc_path", lambda d: d["chains"][0].update(poc_generated=True)),
            ("chains[0].poc_path (required when poc_generated is true)",
             lambda d: d["chains"][0].update(poc_generated=True, poc_path="")),
            ("rejected[0].duplicate_of", lambda d: d["rejected"][0].update(reason_code="DUPLICATE_OF")),
            ("coverage.stage_counts.raw", lambda d: d["coverage"]["stage_counts"].pop("raw")),
        ):
            doc = _load(VALID)
            edit(doc)
            broken.append((label, doc))
        for label, doc in broken:
            with self.subTest(label):
                with self.assertRaises(mod.MissingField) as caught:
                    _render(doc)
                self.assertIn(label, str(caught.exception))
        with self.assertRaises(mod.MissingField) as caught:
            mod.render_html(_load(VALID), _template() + "{{NO_SUCH_SLOT}}")
        self.assertEqual(caught.exception.slot, "NO_SUCH_SLOT")
        with self.assertRaises(ValueError):  # a template without the S10 tile is not this renderer's template
            mod.render_html(_load(VALID), "<html></html>")
        doc = _load(VALID)
        doc["chains"][0].update(poc_generated=True, poc_path="security-scan/poc_x.html")
        self.assertIn("- **PoC page:** `security-scan/poc_x.html`", mod.render_markdown(doc))

    def test_control_character_in_target_name_exits_1_naming_the_field(self):
        for name in ("a\x00b", "a\x1bb", "a\nb", "a\x7fb"):
            doc = _load(VALID)
            doc["run"]["target_path"] = "C:/x/" + name
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                out = os.path.join(tmp, "out")
                proc = _cli([_write_json(tmp, doc), "--template-dir", ASSETS, "--out-dir", out])
                self.assertNotIn("Traceback", proc.stderr)
                self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
                self.assertIn("run.target_path (directory name has a control character)", proc.stdout)
                self.assertFalse(os.path.exists(out), "nothing may be written on a missing field")
        doc = _load(VALID)
        doc["run"]["target_path"] = "C:/a\x00b/demo"  # only the name reaches a file name; the rest is escaped
        self.assertIn("**Target:** `C:/a\\x00b/demo`", mod.render_markdown(doc))

    def test_s10_skip_count_rendered(self):
        doc = _load(RUNS[1])
        md, page = _render(doc)
        self.assertIn("0 checked · 8 skipped (unchanged)", page)
        doc["coverage"]["stage_counts"]["s10_skipped_unchanged"] = 3
        md, page = _render(doc)
        self.assertIn("5 checked · 3 skipped (unchanged)", page)
        self.assertIn('Fact-Verification (S10)</div><div class="vuln-detail-content">5 checked · 3 skipped (unchanged)<', page)
        self.assertIn("- **Fact-verification (s10):** 5 checked · 3 skipped (unchanged)", md)
        doc["coverage"]["stage_counts"]["s10_skipped_unchanged"] = 9
        with self.assertRaises(mod.MissingField):
            mod.render_html(doc, _template())
        # a finding that s10 itself rejected was checked too, though findings[] no longer holds it
        doc = _load(RUNS[0])
        doc["rejected"].append({
            "id": "0123456789abcdef", "title": "Open redirect in login", "file": "app/auth.py", "line_start": 70,
            "reason_code": "HALLUCINATED_REF", "reason": "sink_ref cites a line that does not exist",
            "rejected_at_stage": "s10", "duplicate_of": None, "cvss_vector": None,
        })
        md, page = _render(doc)
        with self.subTest("s10 rejection counts as checked"):
            self.assertIn(">9 checked · 0 skipped (unchanged)<", page)
            self.assertIn("- **Fact-verification (s10):** 9 checked · 0 skipped (unchanged)", md)
            self.assertIn('id="stat-total">8<', page)  # the total is still what findings[] holds

    def test_rescan_fields_render(self):
        doc = _load(os.path.join(HERE, "fixtures", "valid-1.2.json"))
        doc["run"]["fixed"] = [{"id": "6a05a67fa6d67cab", "title": "SQLi <b>", "reason": "bound at a.py:3 &"}]
        doc["findings"][0]["moved_from"] = "aaaabbbbccccdddd"
        doc["coverage"]["deep_dived_total"] = 7
        md, page = _render(doc)
        check = doc["findings"][0]["fix_check"]
        for verdict, label in (("fixed", "Fixed"), ("still-present", "Still present"),
                               ("gap", "Fixed, with a gap"), ("inconclusive", "Inconclusive")):
            for overridden in (False, True):
                check.update(verdict=verdict, overridden=overridden, reason="R <b>&")
                md, page = _render(doc)
                want = label + (" (overridden)" if overridden else "")
                self.assertIn("- **Fix check:** %s — R \\<b>&" % want, md)
                self.assertIn("<strong>%s</strong> &mdash; R &lt;b&gt;&amp;" % html.escape(want), page)
        since = md.split("## 7. Since last run")[1]
        self.assertIn("- **Fixed this run:**\n  - `6a05a67fa6d67cab` — SQLi \\<b> — bound at a.py:3 &", since)
        self.assertIn("Fixed This Run", page)
        self.assertIn("6a05a67fa6d67cab</span> SQLi &lt;b&gt; &mdash; bound at a.py:3 &amp;", page)
        self.assertIn("- **Moved from:** `aaaabbbbccccdddd`", md)
        self.assertIn("- **Commit:** `0123456`", md)
        self.assertIn('Moved From</div><div class="vuln-detail-content"><span class="vuln-location">aaaabbbbccccdddd', page)
        self.assertIn('Commit</div><div class="vuln-detail-content"><span class="vuln-location">0123456<', page)
        self.assertIn("- **Deep-dived:** 7 of 12 files", md)
        self.assertIn(">7/12<", page)
        doc["coverage"]["deep_dived_total"] = None
        doc["run"]["fixed"] = []
        md, page = _render(doc)
        self.assertNotIn("Deep-dived", md)
        self.assertNotIn("Deep-dived", page)
        self.assertNotIn("Fixed this run", md)
        self.assertNotIn("Fixed This Run", page)

    def test_unknown_fix_verdict_is_a_missing_field(self):
        doc = _load(os.path.join(HERE, "fixtures", "valid-1.2.json"))
        doc["findings"][0]["fix_check"]["verdict"] = "bogus"
        with self.assertRaisesRegex(mod.MissingField, r"findings\[0\]\.fix_check\.verdict \(unknown verdict 'bogus'\)"):
            mod.render_markdown(doc)

    def test_1_1_document_shows_no_rescan_labels(self):
        md, page = _render(_load(VALID))
        for text in (md, page):
            self.assertNotIn("Fix check", text)
            self.assertNotIn("Fix Check", text)
            self.assertNotIn("Deep-dived", text)

    def test_apparently_fixed_rendered(self):
        fixed = "aaaabbbbccccdddd"  # also valid.json's chain id, so only the text after the heading counts
        doc = _load(VALID)
        doc["run"]["apparently_fixed"] = [fixed]
        md, page = _render(doc)
        self.assertIn(fixed, md.split("## 7. Since last run")[1])
        self.assertIn(fixed, page.split("Since Last Run")[-1])
        clause = "Absence is not proof of a fix; a suffixed id (-2, -3, ...) may have been renumbered rather than fixed; "
        self.assertIn(clause + "read it against coverage: 5/5 planned chunks completed; lenses skipped: memory-safety.", md)
        self.assertIn(html.escape(clause), page)
        doc["run"]["apparently_fixed"] = []
        md, page = _render(doc)
        self.assertNotIn(fixed, md.split("## 7. Since last run")[1])
        self.assertNotIn(fixed, page.split("Since Last Run")[-1])
        for out in (md, page):
            self.assertIn("No prior-run findings are absent this run.", out)
        # each finding's status and first_seen_run are stated too
        md, page = _render(_load(RUNS[1]))
        self.assertIn("- **Carried:** `0d8fb43b27bc77bd` (first seen run 1)", md)
        self.assertIn("- **id:** `0d8fb43b27bc77bd` (first seen run 1)", md)
        self.assertIn("#### [HIGH] Unauthenticated SQL injection in /search via q parameter — carried", md)
        self.assertIn("- **New:** none", md)
        self.assertEqual(page.count('badge badge-status carried">CARRIED &middot; first seen run 1<'), 8)
        self.assertIn('<div class="mini-stat carried"><div class="mini-stat-value">8<', page)
        self.assertNotIn("badge-status new", mod.render_html(_load(RUNS[0]), _template()))

    def test_symlinked_out_dir_or_report_is_refused(self):
        stem = mod.report_basename(_load(VALID))
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_json(tmp, _load(VALID))
            real, linked, out = (os.path.join(tmp, name) for name in ("real", "linked", "out"))
            os.makedirs(real)
            os.makedirs(out)
            victim = os.path.join(tmp, "victim.txt")
            with open(victim, "w", encoding="utf-8") as fh:
                fh.write("keep")
            try:
                os.symlink(real, linked, target_is_directory=True)
                os.symlink(victim, os.path.join(out, stem + "_report.html"))
            except (OSError, NotImplementedError) as exc:
                self.skipTest("this platform cannot create symlinks (%s)" % exc)
            for label, out_dir in (("symlinked out dir", linked), ("symlinked report file", out)):
                with self.subTest(label):
                    proc = _cli([path, "--template-dir", ASSETS, "--out-dir", out_dir])
                    self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                    self.assertIn("error:", proc.stderr)
            self.assertEqual(os.listdir(real), [])
            self.assertEqual(os.listdir(out), [stem + "_report.html"])  # the Markdown was not written either
            with open(victim, encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "keep")

    def test_report_matches_json_passes(self):
        for path in RUNS:
            stem = os.path.basename(path)[: -len("_findings.json")]
            with tempfile.TemporaryDirectory() as tmp:
                proc = _cli([path, "--template-dir", ASSETS, "--out-dir", tmp])
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                md = os.path.join(tmp, stem + "_report.md")
                page = os.path.join(tmp, stem + "_report.html")
                self.assertEqual(proc.stdout.splitlines(), [md, page])
                check = subprocess.run([sys.executable, CHECKER, path, md, page],
                                       capture_output=True, encoding="utf-8")
                self.assertEqual(check.returncode, 0, check.stdout)
                for written, name in ((md, stem + "_report.md"), (page, stem + "_report.html")):
                    with open(written, "rb") as fresh, open(os.path.join(SCAN_DIR, name), "rb") as committed:
                        data = fresh.read()
                        self.assertNotIn(b"\r", data)  # LF on every platform, so one document renders to one set of bytes
                        # the committed copy may be CRLF in a core.autocrlf checkout; the blob it came from is LF
                        self.assertTrue(data == committed.read().replace(b"\r\n", b"\n"),
                                        "%s is not what the renderer writes: regenerate it, never edit it" % name)
        # repo text can carry a lone surrogate, a terminal escape and a CR: none may break the write or reach a file raw
        doc = _load(RUNS[0])
        doc["findings"][0]["code_snippet"] = "a\udce9b\x1b[31mc\x9bd\re\r\nf\x00g\x7fh"
        with tempfile.TemporaryDirectory() as tmp:
            proc = _cli([_write_json(tmp, doc), "--template-dir", ASSETS, "--out-dir", tmp])
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            for written in proc.stdout.splitlines():
                with open(written, "rb") as fh:
                    data = fh.read()
                self.assertIn(b"a\\udce9b\\x1b[31mc\\x9bd\ne\nf\\x00g\\x7fh", data)
                for raw in (b"\x1b", b"\r", b"\x00", b"\x7f"):
                    self.assertNotIn(raw, data)

    def test_report_with_wrong_counts_fails(self):
        for path in RUNS:
            stem = os.path.join(SCAN_DIR, os.path.basename(path)[: -len("_findings.json")])
            cut = _load(path)
            cut["findings"] = cut["findings"][:-1]
            for finding in cut["findings"]:
                finding["severity"]["overall"] = "critical"
            retiered = _load(path)
            first = retiered["findings"][0]["severity"]
            first["overall"] = "low" if first["overall"] != "low" else "high"
            for name, doc in (("one fewer, all critical", cut), ("one finding re-tiered", retiered)):
                with self.subTest(run=os.path.basename(path), doc=name), tempfile.TemporaryDirectory() as tmp:
                    check = subprocess.run([sys.executable, CHECKER, _write_json(tmp, doc),
                                            stem + "_report.md", stem + "_report.html"],
                                           capture_output=True, encoding="utf-8")
                    self.assertEqual(check.returncode, 1, check.stdout)

    def test_code_span_values_are_verbatim(self):
        # inside a code span a backslash is literal and "<" is plain text, so nothing there is escaped
        doc = _load(RUNS[0])
        doc["run"]["target_path"] = "C:\\Projects\\demo"
        doc["findings"][0]["file"] = "app\\routes.py"
        doc["findings"][0]["sink_ref"] = "app/routes.py:12 <query>"
        md = mod.render_markdown(doc)
        with self.subTest("a backslash path and a <"):
            self.assertIn("**Target:** `C:\\Projects\\demo`\n", md)
            self.assertIn("- **Location:** `app\\routes.py:27-32` (source `app/routes.py:27`, "
                          "sink `app/routes.py:12 <query>`)\n", md)
            for span in _spans(md):
                self.assertNotIn("\\\\", span)
                self.assertNotIn("\\<", span)
        # the span cannot be left: its delimiter is longer than any backtick run inside, padded at a backtick, one line;
        # an empty value is one space, because the padding test reads its first character
        for value, span in (("a`b", "``a`b``"), ("`x", "`` `x ``"), ("x`", "`` x` ``"), ("`", "`` ` ``"),
                            ("```", "```` ``` ````"), ("a\n  b", "`a b`"), ("", "` `")):
            doc["findings"][0]["id"] = value
            with self.subTest(value):
                self.assertIn("- **id:** " + span + "\n", mod.render_markdown(doc))
        # prose has no code span: every backtick in it is escaped, paired or not, so none can flip which text is code
        doc = _load(RUNS[0])
        doc["rejected"][1]["file"] = "app/<img src=x onerror=1>.py"
        doc["rejected"][1]["line_start"] = 48
        for title, shown in (
            ("Use of a`b in handler", r"Use of a\`b in handler"),
            ("Use of a`b``c in handler", r"Use of a\`b\`\`c in handler"),
            ("Use of `eval` in handler", r"Use of \`eval\` in handler"),
            ("Use of `a``b` in handler", r"Use of \`a\`\`b\` in handler"),
            (r"Use of a\`b in handler", r"Use of a\\\`b in handler"),
        ):
            doc["rejected"][1]["title"] = title
            md = mod.render_markdown(doc)
            with self.subTest("backticks in prose: " + title):
                self.assertIn(shown + " (`app/<img src=x onerror=1>.py:48`)", md)
                self.assertIsNone(UNESCAPED_LT.search(_outside_code(md)))
        # a link takes in what follows its "](" before any backtick is read, so a live one could swallow the opener of
        # the next code span and leave that span's content as raw HTML; the opener is escaped as well
        tag = "app/<img src=x onerror=alert(1)>.py"
        for label, title, file, shown in (
            ("L1", "see [x](a`b) and c` here", tag, r"see [x]\(a\`b) and c\` here"),
            ("L1b", "see ![x](a`b) and c` here", tag, r"see ![x]\(a\`b) and c\` here"),
            ("L1c", 'see [x](u "a`b") and c` here', tag, r'see [x]\(u "a\`b") and c\` here'),
            ("L2", '[x](y "', 'a")<img src=x onerror=alert(1)>', r'[x]\(y "'),
        ):
            doc["rejected"][1].update(title=title, file=file)
            md = mod.render_markdown(doc)
            with self.subTest(label):
                self.assertIn("%s (`%s:48`)" % (shown, file), md)
                self.assertIsNone(UNESCAPED_LT.search(_outside_code(md)))
        # a table cell escapes its pipes, a code span in it included
        doc = _load(RUNS[0])
        doc["coverage"]["lenses_skipped"][0].update(lens="p|q", reason="a|b")
        with self.subTest("a pipe in a cell"):
            self.assertIn("| `p\\|q` | a\\|b |\n", mod.render_markdown(doc))
            self.assertEqual(mod._cell("a|b <c>"), "a\\|b \\<c>")  # on its own it formats the value, then escapes the pipe
            self.assertEqual(mod._cell("p|q <c>", code=True), "`p\\|q <c>`")

    def test_markdown_survives_a_hostile_value_in_every_field(self):
        # any string in the document, hostile in turn: none may forge structure, hide the closing note, leak a "<"
        # or open a link, so an interpolation site that forgets its helper is a red test here
        base = _walkable()
        baseline = mod.render_markdown(base)
        outline = len(re.findall(r"^#{1,6} ", FENCE.sub("", baseline), re.M))
        leaves = list(_leaf_paths(base))
        visited = []
        for path in leaves:
            doc = copy.deepcopy(base)
            _set_leaf(doc, path, HOSTILE)
            visited.append(path)
            with self.subTest(".".join(str(step) for step in path)):
                try:
                    md = mod.render_markdown(doc)
                except mod.MissingField:
                    self.assertTrue(_validated(path), "the renderer refused a field it does not validate")
                    continue
                self.assertFalse(_validated(path), "a validated field was printed")
                body = FENCE.sub("", md)
                self.assertEqual(len(re.findall(r"^## ", body, re.M)), 8)
                self.assertEqual(len(re.findall(r"^#{1,6} ", body, re.M)), outline)
                self.assertIn(CLOSING_NOTE, md)
                rest = _outside_code(md)
                self.assertIsNone(UNESCAPED_LT.search(rest))
                self.assertNotIn("](", rest)  # a live link can swallow a span's backtick; the model cannot see that
        self.assertEqual(visited, leaves)  # no field went unprobed
        self.assertEqual(len(leaves), _count_strings(base))


if __name__ == "__main__":
    unittest.main()
