#!/usr/bin/env python3
"""Render a findings.json into the Markdown and HTML reports (s11).

Usage: python render_report.py <findings.json> --template-dir <dir> --out-dir <dir>
Exit:  0 written
       1 a field is missing or unusable: prints `missing field for {{SLOT}}: <path>`, writes nothing
       2 usage, I/O or malformed input
"""
import argparse
import html
import json
import os
import re
import sys
from pathlib import PureWindowsPath

TIERS = ("critical", "high", "medium", "low", "informational")
STATUSES = ("new", "carried", "regressed")
CSS = {"informational": "info"}  # the template's class and data-tier name for that tier
S10_TILE = "{{TOTAL_FINDINGS}} confirmed"  # the template tile that has no slot for the skip count
CLOSING_NOTE = (
    "These are LLM-generated triage candidates requiring human review, not confirmed vulnerabilities. "
    "The call-graph and reachability reasoning behind them is a best-effort textual read, not a compiled one, "
    "and can miss dynamic dispatch, reflection, and framework routing."
)
NOTHING_FIXED = "No prior-run findings are absent this run."
NOTHING_REJECTED = "Nothing was rejected this run."
NOTHING_REJECTED_HTML = "No candidates were rejected this run (<code>rejected</code> is empty)."


class MissingField(Exception):
    """A field the report needs is absent from findings.json."""

    def __init__(self, slot, field):
        super().__init__(slot, field)
        self.slot, self.field = slot, field

    def __str__(self):
        return "missing field for {{%s}}: %s" % (self.slot, self.field)


class _Strict(dict):
    """A dict that raises MissingField, naming the dotted path, for an absent key."""

    def __init__(self, data, path):
        super().__init__((key, _wrap(value, _join(path, key))) for key, value in data.items())
        self._path = path

    def __missing__(self, key):
        raise MissingField(None, _join(self._path, key))


def _join(path, key):
    return "%s.%s" % (path, key) if path else key


def _wrap(value, path=""):
    if isinstance(value, dict):
        return _Strict(value, path)
    if isinstance(value, list):
        return [_wrap(item, "%s[%d]" % (path, index)) for index, item in enumerate(value)]
    return value


def _in_slot(slot, build, *args):
    try:
        return build(*args)
    except MissingField as exc:
        if exc.slot is None:
            exc.slot = slot
        raise


# C0 controls except tab and newline, plus DEL and C1: a quoted snippet must not drive whoever cats the report
CONTROLS = {code: "\\x%02x" % code for code in [*range(9), 11, 12, *range(14, 32), *range(127, 160)]}


def _safe(text):
    return re.sub(r"\r\n?", "\n", text).translate(CONTROLS)


def _app_name(run):
    name = PureWindowsPath(run["target_path"]).name
    if not name:
        raise MissingField(None, "run.target_path (has no directory name)")
    # the name becomes part of the report file names
    if re.search(r"[\x00-\x1f\x7f-\x9f]", name):
        raise MissingField(None, "run.target_path (directory name has a control character)")
    return name


def _scan_date(run):
    date = run["date"][:10]
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", date):
        raise MissingField(None, "run.date (not an ISO 8601 date)")
    return date


def _by_tier(findings):
    groups = {tier: [] for tier in TIERS}
    for index, finding in enumerate(findings):
        tier = finding["severity"]["overall"]
        if tier not in groups:
            raise MissingField(None, "findings[%d].severity.overall (unknown tier %r)" % (index, tier))
        groups[tier].append(finding)
    return groups


def _by_status(findings):
    groups = {status: [] for status in STATUSES}
    for index, finding in enumerate(findings):
        status = finding["status"]
        if status not in groups:
            raise MissingField(None, "findings[%d].status (unknown status %r)" % (index, status))
        groups[status].append(finding)
    return groups


def _loc(finding):
    start, end = finding["line_start"], finding["line_end"]
    return "%s:%s" % (finding["file"], start if start == end else "%s-%s" % (start, end))


def _duplicate_of(item):
    if item["duplicate_of"] is None:
        raise MissingField(None, _join(item._path, "duplicate_of") + " (required for DUPLICATE_OF)")
    return item["duplicate_of"]


def _prior_runs(run):
    clauses = ["run %s — %s — %s confirmed" % (p["n"], p["date"], p["findings_count"]) for p in run["prior_runs"]]
    return "; ".join(clauses) or "none (first recorded run)"


def _s10_text(d):
    skipped = d["coverage"]["stage_counts"]["s10_skipped_unchanged"]
    kept = len(d["findings"]) - skipped
    if kept < 0:
        raise MissingField(None, "coverage.stage_counts.s10_skipped_unchanged (%d skipped, %d findings)"
                           % (skipped, len(d["findings"])))
    removed = sum(1 for item in d["rejected"] if item["rejected_at_stage"] == "s10")  # looked at, then rejected
    return "%d checked · %d skipped (unchanged)" % (kept + removed, skipped)


FIX_VERDICTS = {"fixed": "Fixed", "still-present": "Still present", "gap": "Fixed, with a gap",
                "inconclusive": "Inconclusive"}


def _fix_verdict(finding):
    check = finding.get("fix_check")
    if not check:
        return None
    if check["verdict"] not in FIX_VERDICTS:
        raise MissingField(None, _join(check._path, "verdict") + " (unknown verdict %r)" % check["verdict"])
    return FIX_VERDICTS[check["verdict"]] + (" (overridden)" if check["overridden"] else "")


def _deep_dived(d):
    cov = d["coverage"]
    done, total = cov.get("deep_dived_total"), cov.get("attack_surface_total")
    return "%d of %d files" % (done, total) if isinstance(done, int) and isinstance(total, int) else None


def _fixed_note(d):
    cov = d["coverage"]
    lenses = ", ".join(item["lens"] for item in cov["lenses_skipped"]) or "none"
    return ("Absence is not proof of a fix; a suffixed id (-2, -3, ...) may have been renumbered rather than fixed; "
            "read it against coverage: %d/%d planned chunks completed; lenses skipped: %s."
            % (cov["chunks_completed"], cov["chunks_planned"], lenses))


def report_basename(doc):
    """<target directory name>_<date>_run-<n>, the stem of both report files."""
    return _in_slot("REPORT_FILENAME", _basename, _wrap(doc))


def _basename(d):
    run = d["run"]
    return "%s_%s_run-%d" % (_app_name(run), _scan_date(run), run["n"])


# ── Markdown ──
# shortcut: * and _ in values only restyle text (inline links, images and code are inert), escape them for plain text


def _line(text):
    # prose on one line; \ < ` and "](" escaped, and a block marker at its head: no value opens HTML, code or a link
    text = " ".join(str(text).split()).replace("\\", "\\\\").replace("<", "\\<")
    text = text.replace("`", "\\`").replace("](", "]\\(")
    text = re.sub(r"^(\d{1,9})([.)])(?= |$)", r"\1\\\2", text)
    return re.sub(r"^(?=#{1,6}(?: |$)|[-+*](?: |$)|>|-{2,}|(?:[*_] *){3,}|~{3,}|\[[^\]]*\]:)", r"\\", text)


def _code(text):
    # a value in a code span: one line, nothing escaped, and a delimiter longer than any backtick run the value holds
    text = " ".join(str(text).split()) or " "
    ticks = "`" * (1 + max((len(run) for run in re.findall(r"`+", text)), default=0))
    pad = " " if text[0] == "`" or text[-1] == "`" else ""
    return ticks + pad + text + pad + ticks


def _cell(text, code=False):
    return (_code if code else _line)(text).replace("|", "\\|")


def _fence(code):
    ticks = "`" * max(3, 1 + max((len(run) for run in re.findall(r"`+", code)), default=0))
    return "%s\n%s\n%s" % (ticks, code, ticks)


def _md_summary(d):
    count = {tier: len(group) for tier, group in _by_tier(d["findings"]).items()}
    total = len(d["findings"])
    rows = ["| %s | %d |" % (tier.capitalize(), count[tier]) for tier in TIERS]
    info = ", %d informational" % count["informational"] if count["informational"] else ""
    sentence = ("%d finding(s): %d critical, %d high, %d medium, %d low%s; %d exploit chain(s); "
                "%d candidate(s) rejected and listed in the audit trail."
                % (total, count["critical"], count["high"], count["medium"], count["low"], info,
                   len(d["chains"]), len(d["rejected"])))
    table = ["| Severity | Count |", "|---|---|"] + rows + ["| **Total findings** | **%d** |" % total]
    return "\n".join(table + ["", sentence])


def _md_finding(finding):
    status = finding["status"]
    carried = status != "new"
    lines = [
        "#### [%s] %s%s" % (finding["severity"]["overall"].upper(), _line(finding["title"]),
                            " — " + _line(status) if carried else ""),
        "- **id:** %s%s" % (_code(finding["id"]), " (first seen run %s)" % finding["first_seen_run"] if carried else ""),
        "- **CWE:** " + _line(finding["cwe"] or "—"),
        "- **Location:** %s (source %s, sink %s)" % (
            _code(_loc(finding)), _code(finding["source_ref"]), _code(finding["sink_ref"])),
        "- **CVSS:** " + _code(finding["cvss_vector"]),
        "- **Confidence:** %s — %s" % (finding["confidence"]["score"], _line(finding["confidence"]["reason"])),
    ]
    if finding.get("commit"):
        lines.append("- **Commit:** " + _code(finding["commit"][:7]))
    if finding.get("moved_from"):
        lines.append("- **Moved from:** " + _code(finding["moved_from"]))
    if finding["also_seen_at"]:
        lines.append("- **Also seen at:** " + ", ".join(_code(ref) for ref in finding["also_seen_at"]))
    if _fix_verdict(finding):
        lines.append("- **Fix check:** %s — %s" % (_fix_verdict(finding), _line(finding["fix_check"]["reason"])))
    lines += ["", "**Impact.** " + _line(finding["impact"]),
              "", "**Exploit scenario.** " + _line(finding["exploit_scenario"])]
    if finding["preconditions"]:  # a blank item would read as a setext underline, so it shows a dash
        lines += ["", "**Preconditions:**"] + ["- " + (_line(item) or "—") for item in finding["preconditions"]]
    lines += ["", "**Recommendation.** " + _line(finding["recommendation"]), "", _fence(finding["code_snippet"])]
    return "\n".join(lines)


def _md_findings(d):
    groups = _by_tier(d["findings"])
    parts = ["### %s severity\n\n%s" % (tier.capitalize(), "\n\n---\n\n".join(_md_finding(f) for f in groups[tier]))
             for tier in TIERS if groups[tier]]
    return "\n\n".join(parts) or "No findings this run."


def _poc(chain):
    if not chain["poc_generated"]:
        return "none generated"
    if not chain["poc_path"]:
        raise MissingField(None, _join(chain._path, "poc_path") + " (required when poc_generated is true)")
    return _code(chain["poc_path"])


def _md_chain(chain):
    return "\n".join([
        "### Chain %s — %s" % (_code(chain["id"]), _line(chain["title"])),
        "- **Severity:** %s — %s" % (_line(chain["severity"].upper()), _code(chain["cvss_vector"])),
        "- **Steps:** " + " → ".join(_code(step) for step in chain["steps"]),
        "- **PoC page:** " + _poc(chain),
        "",
        _line(chain["narrative"]),
    ])


def _md_positive(control):
    refs = " (%s)" % ", ".join(_code(ref) for ref in control["file_refs"]) if control["file_refs"] else ""
    return "- **%s** — %s%s" % (_line(control["title"]), _line(control["description"]), refs)


def _md_rejected(item):
    dup = " of %s" % _code(_duplicate_of(item)) if item["reason_code"] == "DUPLICATE_OF" else ""
    scored = " (scored %s)" % _code(item["cvss_vector"]) if item["cvss_vector"] else ""
    return "- **%s** — %s (%s) — rejected at %s, %s%s%s. %s" % (
        _code(item["id"]), _line(item["title"]), _code("%s:%s" % (item["file"], item["line_start"])),
        _line(item["rejected_at_stage"]), _code("reason_code: %s" % item["reason_code"]), dup, scored,
        _line(item["reason"]))


def _md_coverage(d):
    cov = d["coverage"]
    lines = [
        "- **Chunks:** %s/%s planned chunks completed" % (cov["chunks_completed"], cov["chunks_planned"]),
        "- **Files:** %s/%s files in scope examined" % (cov["files_examined"], cov["files_in_scope"]),
        "- **Lenses run:** " + (", ".join(_code(lens) for lens in cov["lenses_run"]) or "none"),
        "- **Fact-verification (s10):** " + _s10_text(d),
    ]
    if _deep_dived(d):
        lines.append("- **Deep-dived:** " + _deep_dived(d))
    lines.append("")
    skipped = cov["lenses_skipped"]
    if skipped:
        lines += ["Lenses skipped (%d):" % len(skipped), "", "| Lens | Reason |", "|---|---|"]
        lines += ["| %s | %s |" % (_cell(item["lens"], code=True), _cell(item["reason"])) for item in skipped]
    else:
        lines.append("No lenses were skipped.")
    notes = cov["truncation_notes"]
    lines += ["", "**Truncation notes.**" + ("" if notes else " No truncation this run.")]
    if notes:
        lines += [""] + ["- " + _line(note) for note in notes]
    return "\n".join(lines)


def _md_since(d):
    run = d["run"]
    lines = ["Mode: %s. Prior runs: %s." % (_line(run["mode"]), _line(_prior_runs(run))), ""]
    groups = _by_status(d["findings"])
    for status in STATUSES:
        seen = ["%s (first seen run %s)" % (_code(f["id"]), f["first_seen_run"]) for f in groups[status]]
        lines.append("- **%s:** %s" % (status.capitalize(), ", ".join(seen) or "none"))
    fixed = run["apparently_fixed"]
    detail = "%s. %s" % (", ".join(_code(i) for i in fixed), _line(_fixed_note(d))) if fixed else NOTHING_FIXED
    lines.append("- **No longer detected:** " + detail)
    if run.get("fixed"):
        lines.append("- **Fixed this run:**")
        lines += ["  - %s — %s — %s" % (_code(f["id"]), _line(f["title"]), _line(f["reason"])) for f in run["fixed"]]
    return "\n".join(lines)


def _markdown(d):
    run = d["run"]
    stack = ", ".join(run["tech_stack"])
    header = "\n".join([
        "# Security Scan Report — " + _line(_app_name(run)),
        "",
        "**Target:** " + _code(run["target_path"]),
        "**Date:** " + _scan_date(run),
        "**Files scanned:** %s%s" % (run["file_count"], " (%s)" % _line(stack) if stack else ""),
        "**Run:** %s (mode: %s; %d prior run(s))" % (run["n"], _line(run["mode"]), len(run["prior_runs"])),
    ])
    sections = [
        ("1. Executive summary", _md_summary(d)),
        ("2. Findings", _md_findings(d)),
        ("3. Exploit chains",
         "\n\n".join(_md_chain(c) for c in d["chains"]) or "No exploit chains were identified this run."),
        ("4. Positive controls observed",
         "\n".join(_md_positive(p) for p in d["positive_controls"]) or "No positive controls were recorded this run."),
        ("5. Audit trail appendix — findings considered and rejected",
         "\n\n".join(_md_rejected(r) for r in d["rejected"]) or NOTHING_REJECTED),
        ("6. Coverage", _md_coverage(d)),
        ("7. Since last run", _md_since(d)),
        ("8. Closing note", CLOSING_NOTE),
    ]
    return header + "\n\n" + "\n\n".join("## %s\n\n%s" % section for section in sections) + "\n"


def render_markdown(doc):
    return _safe(_in_slot("MARKDOWN", _markdown, _wrap(doc)))


# ── HTML ──


def _e(value):
    return html.escape(str(value))


def _pill(text):
    return '<span class="vuln-location">%s</span>' % _e(text)


def _stat(value, label, extra=""):
    return ('<div class="mini-stat%s"><div class="mini-stat-value">%s</div><div class="mini-stat-label">%s</div></div>'
            % (" " + extra if extra else "", _e(value), label))


def _detail(label, body, cls="vuln-detail-content", last=False):
    style = ' style="margin-bottom:0;"' if last else ""
    return ('<div class="vuln-detail"%s><div class="vuln-detail-label">%s</div><div class="%s">%s</div></div>'
            % (style, label, cls, body))


def _callout(kind, icon, title, text):
    return ('<div class="callout-%s"><div class="callout-header"><span class="callout-icon">%s</span>'
            '<span class="callout-title">%s</span></div><div class="callout-body">%s</div></div>'
            % (kind, icon, title, _e(text)))


def _section(title, color, body):
    return ('<div class="section">\n  <div class="section-title" style="color:%s;">%s</div>\n%s\n</div>'
            % (color, title, body))


def _vuln_card(finding):
    tier = finding["severity"]["overall"]
    css = CSS.get(tier, tier)
    status = finding["status"]
    badge = ""
    if status != "new":
        badge = '<span class="badge badge-status %s">%s &middot; first seen run %s</span>' % (
            _e(status), _e(status.upper()), _e(finding["first_seen_run"]))
    body = [
        _detail("Description", "<p>%s</p>" % _e(finding["description"])),
        '<div class="vuln-detail"><div class="vuln-detail-label">Vulnerable Code</div><div class="code-block">%s</div>'
        '<div class="vuln-location">%s</div></div>' % (_e(finding["code_snippet"]), _e(_loc(finding))),
        '<div class="vuln-grid">%s%s</div>' % (
            _callout("exploit", "!", "Exploit Scenario", finding["exploit_scenario"]),
            _callout("recommend", "+", "Recommendation", finding["recommendation"])),
        _detail("Data Flow", "<strong>Source:</strong> %s<br><strong>Sink:</strong> %s"
                % (_e(finding["source_ref"]), _e(finding["sink_ref"]))),
    ]
    if finding.get("commit"):
        body.append(_detail("Commit", _pill(finding["commit"][:7])))
    if finding.get("moved_from"):
        body.append(_detail("Moved From", _pill(finding["moved_from"])))
    if finding["also_seen_at"]:
        body.append(_detail("Also Seen At", "".join(_pill(ref) for ref in finding["also_seen_at"])))
    confidence = finding["confidence"]
    body.append(_detail("Confidence",
                        "<strong>%s</strong> &mdash; %s" % (_e(confidence["score"]), _e(confidence["reason"]))))
    if _fix_verdict(finding):
        body.append(_detail("Fix Check", "<strong>%s</strong> &mdash; %s"
                            % (_e(_fix_verdict(finding)), _e(finding["fix_check"]["reason"]))))
    if finding["threat_ids"]:
        threats = " ".join('<span class="badge badge-threat">%s</span>' % _e(t) for t in finding["threat_ids"])
        body.append(_detail("Threat Model", threats, last=True))
    return "\n".join([
        '<div class="vuln-card %s">' % _e(css),
        '  <div class="vuln-header" onclick="toggle(this)">',
        '    <div class="vuln-header-left">',
        '      <span class="vuln-id %s">%s</span>' % (_e(css), _e(finding["id"])),
        '      <span class="vuln-title">%s</span>%s' % (_e(finding["title"]), badge),
        '    </div>',
        '    <div class="vuln-meta">',
        '      <span class="badge badge-sev %s">%s</span>' % (_e(css), _e(tier.upper())),
        '      <span class="badge badge-cwe">%s</span>' % _e(finding["cwe"] or "—"),
        '      <span class="badge badge-conf">CONF %s</span>' % _e(confidence["score"]),
        '      <span class="badge badge-cvss">%s</span>' % _e(finding["cvss_vector"]),
        '      <span class="chevron">&#9660;</span>',
        '    </div>',
        '  </div>',
        '  <div class="vuln-body">',
    ] + ["    " + part for part in body] + ["  </div>", "</div>"])


def _tier_section(tier, group):
    css = CSS.get(tier, tier)
    return ('<div class="section" data-tier="%s">\n'
            '  <div class="section-title"><span class="sev-dot %s"></span> %s Findings '
            '(<span class="tier-count">%d</span>)</div>\n'
            '%s\n</div>' % (css, css, tier.capitalize(), len(group), "\n".join(_vuln_card(f) for f in group)))


def _chain_card(chain, titles, where):
    severity = chain["severity"]
    steps = []
    for position, step in enumerate(chain["steps"]):
        if step not in titles:
            raise MissingField(None, "%s.steps[%d] (no finding has id %r)" % (where, position, step))
        steps.append('<span class="chain-step">%s %s</span>' % (_e(step), _e(titles[step])))
    return "\n".join([
        '<div class="chain-card">',
        '  <h3><span class="chain-sev %s">%s</span> Chain %s: %s</h3>'
        % (_e(severity), _e(severity.upper()), _e(chain["id"]), _e(chain["title"])),
        '  <div class="chain-flow">%s</div>' % ' <span class="chain-arrow">&rarr;</span> '.join(steps),
        '  <div class="chain-desc">%s</div>' % _e(chain["narrative"]),
        '</div>',
    ])


def _positive_card(control):
    refs = " (%s)" % ", ".join(control["file_refs"]) if control["file_refs"] else ""
    return '<div class="positive-card">\n  <h4>%s</h4>\n  <p>%s%s</p>\n</div>' % (
        _e(control["title"]), _e(control["description"]), _e(refs))


def _rejected_card(item):
    where = _e("%s:%s" % (item["file"], item["line_start"]))
    if item["reason_code"] == "DUPLICATE_OF":
        where += " &middot; duplicate of <code>%s</code>" % _e(_duplicate_of(item))
    if item["cvss_vector"]:
        where += " &middot; scored <code>%s</code>" % _e(item["cvss_vector"])
    return "\n".join([
        '<div class="rejected-card">',
        '  <div class="rejected-header"><span class="vuln-id rejected">%s</span><span class="vuln-title">%s</span>'
        '<span class="badge badge-reason">%s</span><span class="badge badge-stage">%s</span></div>'
        % (_e(item["id"]), _e(item["title"]), _e(item["reason_code"]), _e(item["rejected_at_stage"])),
        "  " + _detail("Reason", "<p>%s</p>" % _e(item["reason"])),
        "  " + _detail("Location", where, last=True),
        '</div>',
    ])


def _coverage_section(d):
    cov = d["coverage"]
    skipped = cov["lenses_skipped"]
    items = "".join('<div class="skip-item"><span class="skip-lens">%s</span><span class="skip-reason">%s</span></div>'
                    % (_e(item["lens"]), _e(item["reason"])) for item in skipped)
    notes = "".join("<p>%s</p>" % _e(note) for note in cov["truncation_notes"]) or "<p>No truncation this run.</p>"
    stats = [_stat("%s/%s" % (cov["chunks_completed"], cov["chunks_planned"]), "Chunks Completed"),
             _stat("%s/%s" % (cov["files_examined"], cov["files_in_scope"]), "Files Examined")]
    if _deep_dived(d):
        stats.append(_stat("%s/%s" % (cov["deep_dived_total"], cov["attack_surface_total"]), "Files Deep-dived"))
    body = [
        '  <div class="mini-stat-grid">%s</div>' % "".join(stats),
        "  " + _detail("Lenses Run", _e(", ".join(cov["lenses_run"]) or "none")),
        "  " + (_detail("Lenses Skipped (%d)" % len(skipped), items, cls="skip-list") if skipped
                else _detail("Lenses Skipped (0)", "No lenses were skipped.")),
        "  " + _detail("Fact-Verification (S10)", _e(_s10_text(d))),
        "  " + _detail("Truncation Notes", notes, last=True),
    ]
    return _section("Coverage", "var(--accent)", "\n".join(body))


def _since_section(d):
    run = d["run"]
    groups = _by_status(d["findings"])
    tiles = "".join(_stat(len(groups[status]), status.capitalize(), status) for status in STATUSES)
    fixed = run["apparently_fixed"]
    detail = "".join(_pill(i) for i in fixed) + "<p>%s</p>" % _e(_fixed_note(d)) if fixed else _e(NOTHING_FIXED)
    info = "Mode: <strong>%s</strong> &middot; Prior runs: %s" % (_e(run["mode"]), _e(_prior_runs(run)))
    body = [
        "  " + _detail("Run Info", info),
        '  <div class="mini-stat-grid">%s</div>' % tiles,
        "  " + _detail("No Longer Detected", detail, last=not run.get("fixed")),
    ]
    if run.get("fixed"):
        rows = "".join("<p>%s %s &mdash; %s</p>" % (_pill(f["id"]), _e(f["title"]), _e(f["reason"]))
                       for f in run["fixed"])
        body.append("  " + _detail("Fixed This Run", rows, last=True))
    return _section("Since Last Run", "var(--accent)", "\n".join(body))


def _findings_html(d):
    groups = _by_tier(d["findings"])
    parts = [_tier_section(tier, groups[tier]) for tier in TIERS if groups[tier]]
    parts = parts or ['<div class="empty-state">No findings this run.</div>']
    titles = {finding["id"]: finding["title"] for finding in d["findings"]}
    if d["chains"]:
        cards = "\n".join(_chain_card(c, titles, "chains[%d]" % i) for i, c in enumerate(d["chains"]))
        parts.append(_section("Exploit Chains (%d)" % len(d["chains"]), "var(--chain)", cards))
    if d["positive_controls"]:
        cards = "\n".join(_positive_card(p) for p in d["positive_controls"])
        title = "Positive Security Controls (%d)" % len(d["positive_controls"])
        parts.append(_section(title, "var(--positive)", cards))
    cards = "\n".join(_rejected_card(r) for r in d["rejected"])
    cards = cards or '<div class="empty-state">%s</div>' % NOTHING_REJECTED_HTML
    parts.append(_section("Audit Trail — Rejected (%d)" % len(d["rejected"]), "var(--text-muted)", cards))
    return "\n\n".join(parts + [_coverage_section(d), _since_section(d)])


def _stage(key):
    return lambda d: d["coverage"]["stage_counts"][key]


def _tier_count(tier):
    return lambda d: len(_by_tier(d["findings"])[tier])


TEXT_SLOTS = {
    "APP_NAME": lambda d: _app_name(d["run"]),
    "TARGET_PATH": lambda d: d["run"]["target_path"],
    "SCAN_DATE": lambda d: _scan_date(d["run"]),
    "FILE_COUNT": lambda d: d["run"]["file_count"],
    "TECH_STACK": lambda d: ", ".join(d["run"]["tech_stack"]),
    "COMMIT": lambda d: "not a git repository" if d["run"]["commit"] is None else d["run"]["commit"],
    "DIRTY": lambda d: "dirty (uncommitted changes)" if d["run"]["dirty"] else "clean",
    "TOTAL_FINDINGS": lambda d: len(d["findings"]),
    "CRITICAL_COUNT": _tier_count("critical"),
    "HIGH_COUNT": _tier_count("high"),
    "MEDIUM_COUNT": _tier_count("medium"),
    "LOW_COUNT": _tier_count("low"),
    "CHAIN_COUNT": lambda d: len(d["chains"]),
    "RAW_FINDINGS": _stage("raw"),
    "FILTERED_COUNT": _stage("filtered"),
    "VERIFIED_COUNT": _stage("verified"),
    "DEDUPED_COUNT": _stage("deduped"),
}
HTML_SLOTS = {"FINDINGS_HTML": _findings_html}  # already escaped, so inserted as is


def _fill(slot, d):
    if slot in HTML_SLOTS:
        return _in_slot(slot, HTML_SLOTS[slot], d)
    if slot not in TEXT_SLOTS:
        raise MissingField(slot, "no findings.json field is mapped to this slot")
    return _e(_in_slot(slot, TEXT_SLOTS[slot], d))


def render_html(doc, template):
    d = _wrap(doc)
    # the prolog keeps the licence notice; every later comment is template documentation
    prolog, tag, rest = template.partition("<html")
    page = prolog + tag + re.sub(r"<!--.*?-->\s*", "", rest, flags=re.S)
    page, tiles = re.subn(re.escape(S10_TILE), lambda m: _e(_in_slot("S10_TILE", _s10_text, d)), page)
    if tiles != 1:
        raise ValueError("template has %d tiles reading %r, expected the one S10 tile" % (tiles, S10_TILE))
    # one pass, so a value that looks like a slot is never substituted
    return _safe(re.sub(r"\{\{([A-Z_]+)\}\}", lambda m: _fill(m.group(1), d), page))


def main(argv):
    parser = argparse.ArgumentParser(prog="render_report.py",
                                     description="Render findings.json into the Markdown and HTML reports.")
    parser.add_argument("findings", help="path to findings.json")
    parser.add_argument("--template-dir", required=True, help="directory holding report-template.html")
    parser.add_argument("--out-dir", required=True, help="directory to write the two reports into")
    args = parser.parse_args(argv[1:])
    # a narrow stdout (cp1252 on a Windows pipe) cannot carry arbitrary paths
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    try:
        with open(args.findings, encoding="utf-8") as fh:
            doc = json.load(fh)
        with open(os.path.join(args.template_dir, "report-template.html"), encoding="utf-8") as fh:
            template = fh.read()
        if not isinstance(doc, dict):
            raise ValueError("%s is not a findings.json object" % args.findings)
        page = render_html(doc, template)
        markdown = render_markdown(doc)
        stem = os.path.join(args.out_dir, report_basename(doc))
    except MissingField as exc:
        print(exc)
        return 1
    except (OSError, ValueError, LookupError, TypeError, AttributeError, RecursionError, OverflowError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2
    try:
        # a scanned repo can commit a symlink at the output path to redirect these writes
        for path in (os.path.normpath(args.out_dir), stem + "_report.md", stem + "_report.html"):
            if os.path.islink(path):
                raise OSError("refusing to write through the symlink %s" % path)
        os.makedirs(args.out_dir, exist_ok=True)
        for path, text in ((stem + "_report.md", markdown), (stem + "_report.html", page)):
            data = text.encode("utf-8", "backslashreplace")  # a lone surrogate is escaped, not fatal
            with open(path, "wb") as fh:  # bytes, so LF on every platform
                fh.write(data)
    except OSError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2
    print(stem + "_report.md")
    print(stem + "_report.html")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
