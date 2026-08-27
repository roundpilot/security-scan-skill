#!/usr/bin/env python3
"""Verify every findings[] entry's code_snippet, line range, and
source_ref/sink_ref actually match the target repo's real source text.

This is the mechanical check behind stage-prompts.md's s10 check #10:
`code_snippet` must match the actual source at the cited lines -- "not a
paraphrase, not reformatted, not reconstructed from a different version of
the file." A snippet that splices together two lines that are not actually
adjacent in the source (e.g. a function's signature spliced onto its last
statement, skipping the body in between) describes code that does not
exist, and must fail here even though every individual line it quotes is
real.

Usage: python check_snippets_match_source.py <findings.json> <target-repo-root>
Exit:  0 clean | 1 with one line per violation (finding id, field, and what
       was wrong) | 2 on execution error.

Standard library only.
"""
import json
import os
import sys


def _normalised_lines(text):
    """Return [(line_no, stripped_text), ...] for every non-blank line in
    text (1-based line numbers). Blank lines are dropped and each kept
    line has its leading/trailing whitespace stripped -- this is the
    normalisation the comparison runs on, so legitimate re-indentation and
    blank-line differences are never flagged, only real content
    differences."""
    kept = []
    for line_no, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.strip()
        if stripped:
            kept.append((line_no, stripped))
    return kept


def _line_matches(source_line, snippet_line):
    """True if a (normalised) snippet line matches a (normalised) source
    line: either they're identical, or the source line is the snippet
    line plus a trailing inline `# ...` comment. Tool-suppression pragmas
    (`# nosec`, `# nosemgrep`, and similar) are routinely left out when a
    finding quotes "the vulnerable lines" -- that omission is not a
    fabrication. The exact match is always tried first; the
    comment-tolerant form only ever narrows a SOURCE line by stripping a
    trailing comment, never rewrites a snippet line, so it cannot paper
    over missing or extra code -- only a trailing comment."""
    if source_line == snippet_line:
        return True
    comment_at = source_line.find(" #")
    if comment_at > 0:
        return source_line[:comment_at].rstrip() == snippet_line
    return False


def _find_occurrences(source_kept, snippet_kept):
    """Return [(first_line_no, last_line_no), ...] for every place the
    ordered, non-blank, normalised snippet lines occur as a CONTIGUOUS run
    within source_kept. Contiguity (after blank lines are dropped from
    both sides) is what catches a snippet that splices together lines
    that are not actually adjacent in the source: each individual line
    may be real, but if other non-blank source lines fall between them,
    no contiguous window matches and this returns no occurrence.
    """
    if not snippet_kept:
        return []
    snippet_texts = [text for _, text in snippet_kept]
    source_texts = [text for _, text in source_kept]
    n = len(snippet_texts)
    occurrences = []
    for start in range(0, len(source_texts) - n + 1):
        window = source_texts[start:start + n]
        if all(_line_matches(window[i], snippet_texts[i]) for i in range(n)):
            occurrences.append((source_kept[start][0], source_kept[start + n - 1][0]))
    return occurrences


def _check_ref(fid, field, ref, target_root, problems):
    """Verify a `path:line` ref (source_ref/sink_ref) cites a file that
    exists under target_root, at a line number that exists in that file."""
    if not isinstance(ref, str) or ":" not in ref:
        problems.append("%s: %s: missing or not a `path:line` string (got %r)" % (fid, field, ref))
        return
    ref_path, _, ref_line_text = ref.rpartition(":")
    try:
        ref_line = int(ref_line_text)
    except ValueError:
        problems.append("%s: %s: %r has a non-integer line number" % (fid, field, ref))
        return
    ref_abs = os.path.join(target_root, ref_path)
    if not os.path.isfile(ref_abs):
        problems.append("%s: %s: cited file %r does not exist under target root" % (fid, field, ref_path))
        return
    with open(ref_abs, encoding="utf-8") as fh:
        line_count = len(fh.read().splitlines())
    if ref_line < 1 or ref_line > line_count:
        problems.append(
            "%s: %s: line %d does not exist in %r (%d lines)"
            % (fid, field, ref_line, ref_path, line_count)
        )


def check_finding(finding, target_root, problems):
    fid = finding.get("id") if isinstance(finding.get("id"), str) else "<missing id>"

    file_rel = finding.get("file")
    if not isinstance(file_rel, str):
        problems.append("%s: file: missing or not a string" % fid)
        return
    file_abs = os.path.join(target_root, file_rel)
    if not os.path.isfile(file_abs):
        problems.append("%s: file: %r does not exist under target root" % (fid, file_rel))
        return

    with open(file_abs, encoding="utf-8") as fh:
        source_text = fh.read()
    source_line_count = len(source_text.splitlines())
    source_kept = _normalised_lines(source_text)

    snippet = finding.get("code_snippet")
    line_start = finding.get("line_start")
    line_end = finding.get("line_end")
    if not isinstance(snippet, str) or not snippet.strip():
        problems.append("%s: code_snippet: missing, empty, or not a string" % fid)
    else:
        occurrences = _find_occurrences(source_kept, _normalised_lines(snippet))
        if not occurrences:
            problems.append(
                "%s: code_snippet: does not appear verbatim (whitespace/blank-line normalised) "
                "anywhere in %s -- it may splice together lines that are not contiguous in the source"
                % (fid, file_rel)
            )
        elif isinstance(line_start, int) and isinstance(line_end, int):
            bracketed = [o for o in occurrences if line_start <= o[0] and o[1] <= line_end]
            if not bracketed:
                problems.append(
                    "%s: line_start/line_end: cited range %s-%s does not bracket the actual "
                    "occurrence of code_snippet in %s (found at line(s) %s)"
                    % (fid, line_start, line_end, file_rel,
                       ", ".join("%d-%d" % o for o in occurrences))
                )

    for field, value in (("line_start", line_start), ("line_end", line_end)):
        if isinstance(value, int) and (value < 1 or value > source_line_count):
            problems.append(
                "%s: %s: %d is out of range for %s (%d lines)"
                % (fid, field, value, file_rel, source_line_count)
            )

    for field in ("source_ref", "sink_ref"):
        _check_ref(fid, field, finding.get(field), target_root, problems)


def main(argv):
    if len(argv) != 3:
        print("usage: check_snippets_match_source.py <findings.json> <target-repo-root>", file=sys.stderr)
        return 2
    findings_path, target_root = argv[1], argv[2]
    try:
        with open(findings_path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, ValueError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2

    if not isinstance(doc, dict) or not isinstance(doc.get("findings"), list):
        print("error: %s has no findings[] array" % findings_path, file=sys.stderr)
        return 2
    findings = doc["findings"]

    problems = []
    try:
        for finding in findings:
            if not isinstance(finding, dict):
                problems.append("<unknown>: finding entry is not an object")
                continue
            check_finding(finding, target_root, problems)
    except OSError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2

    if problems:
        for line in problems:
            print(line)
        print("\n%d violation(s)" % len(problems))
        return 1
    print("OK: %d finding(s) checked against source under %s" % (len(findings), target_root))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
