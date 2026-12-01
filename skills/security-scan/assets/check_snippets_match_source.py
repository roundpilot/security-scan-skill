#!/usr/bin/env python3
"""Verify every findings[] entry's code_snippet, line range, and
source_ref/sink_ref actually match the target repo's real source text.

This is the mechanical check behind agents/s10.md's s10 check #10:
`code_snippet` must match the actual source at the cited lines -- "not a
paraphrase, not reformatted, not reconstructed from a different version of
the file." A snippet that splices together two lines that are not actually
adjacent in the source (e.g. a function's signature spliced onto its last
statement, skipping the body in between) describes code that does not
exist, and must fail here even though every individual line it quotes is
real. A `[REDACTED]` in a snippet line stands for the whole contents of one
quoted literal (a credential value; a line may hold several) or for one
whitespace-free token, the two forms redact.py masks with; redact.literal_spans
and redact.token_ok define both, for the masker and for this check.

Usage: python check_snippets_match_source.py <findings.json> <target-repo-root> [--windows [N]]
       python check_snippets_match_source.py <findings.json> <target-repo-root> --write-bundles <dir>
              [--skip-ids <file> --restored <s5.json>]
Exit:  0 clean | 1 with one line per violation (finding id, field, and what
       was wrong) | 2 on execution error.

--windows [N] changes no exit code: after the check output it prints, per
finding, `## <id>` and the lines within N (default 30) of source_ref, sink_ref and
every line from line_start to line_end, as `### <path>:<first>-<last>` blocks
(overlapping or touching windows merged, lines capped at 500 characters).

--write-bundles <dir> clears <dir>/group-*.json and writes one s10 bundle per group of up to five
findings citing the same `file`: {"findings", "precheck", "ranges": [{"path", "start", "end"}]}, the
ranges being the --windows lines merged across the group. Bundles hold no source text. A finding
listed in the --skip-ids JSON list is left out unless it has a violation or its also_seen_at differs
from its record in the --restored s5.json (s7 gave it a location). A `commit` finding gets
"commit_check": "pass"|"fail" and adds no ranges. Stdout is the violation lines, then one
`group-<k>: <ids>` line per bundle.

A finding with a `commit` is read from that commit (git cat-file blob), not the working tree.

Standard library only.
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from file_hash import git_blob  # noqa: E402
from redact import MARK, literal_spans, token_ok  # noqa: E402

DEFAULT_RADIUS = 30
GROUP_MAX = 5
USAGE = ("usage: check_snippets_match_source.py <findings.json> <target-repo-root> "
         "[--windows [N] | --write-bundles <dir> [--skip-ids <file> --restored <s5.json>]]")
MAX_LINE = 500
REDACTED = MARK  # stands for a credential value in a snippet line
CONTROLS = {code: 0xFFFD for code in range(32) if code != 9}  # C0 controls other than tab


def _read_source(path):
    """Return the text of a source file; bytes that are not UTF-8 become U+FFFD instead of raising."""
    with open(path, "rb") as fh:
        return fh.read().decode("utf-8", errors="replace")


def _split_lines(text):
    """Split text on CRLF, LF or lone CR, as file_hash does, so numbers match an editor (splitlines also breaks on FF, VT, NEL)."""
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    if lines[-1] == "":
        lines.pop()
    return lines


def _commit_text(root, commit, rel):
    """Return the text of rel at commit, or None if the commit or path is not usable."""
    try:
        return git_blob(root, commit, rel).decode("utf-8", errors="replace")
    except OSError:
        return None


def _real_under(root, rel):
    """Return the real path of rel if it lies under root, else None."""
    # shortcut: copy of file_hash._real_under to stay standalone, share it if a third script needs it
    # drive and UNC forms are refused before realpath, which can open a UNC host
    if os.path.isabs(rel) or os.path.splitdrive(rel)[0]:
        return None
    try:
        root = os.path.realpath(root)
        full = os.path.realpath(os.path.join(root, rel))
        return full if os.path.commonpath([root, full]) == root else None
    except ValueError:  # a NUL in the path, or paths on different drives
        return None


def _normalised_lines(text):
    """Return [(line_no, stripped_text), ...] for every non-blank line in
    text (1-based line numbers). Blank lines are dropped and each kept
    line has its leading/trailing whitespace stripped -- this is the
    normalisation the comparison runs on, so legitimate re-indentation and
    blank-line differences are never flagged, only real content
    differences."""
    kept = []
    for line_no, raw in enumerate(_split_lines(text), start=1):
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
    over missing or extra code -- only a trailing comment. Each REDACTED
    marker in the snippet line stands for the non-empty contents of one
    quoted literal of the source line, or for one token redact.token_ok allows."""
    if _same_line(source_line, snippet_line):
        return True
    comment_at = source_line.find(" #")
    if comment_at > 0:
        return _same_line(source_line[:comment_at].rstrip(), snippet_line)
    return False


def _same_line(source_line, snippet_line):
    """True if the lines are equal, or the snippet is the source with some literals' contents or tokens marked."""
    pieces = snippet_line.split(REDACTED)
    if len(pieces) == 1:
        return source_line == snippet_line
    if (len(pieces[0]) + len(pieces[-1]) > len(source_line) or not source_line.startswith(pieces[0])
            or not source_line.endswith(pieces[-1])):
        return False
    spans = literal_spans(source_line)
    contents = {sp[1]: sp[2] for sp in spans if sp[2] > sp[1]}
    n, m, k = len(source_line), len(snippet_line), len(REDACTED)
    # reach[j]: the source positions that snippet_line[:j] can stand for
    reach = [set() for _ in range(m + 1)]
    reach[0].add(0)
    for j in range(m):
        for i in reach[j]:
            if snippet_line.startswith(REDACTED, j):
                after = snippet_line[j + k] if j + k < m else None
                if i in contents:
                    reach[j + k].add(contents[i])
                e = i + 1
                while e <= n and not source_line[e - 1].isspace():
                    if (source_line[e] == after if e < n else after is None) and token_ok(source_line, i, e, spans):
                        reach[j + k].add(e)
                    e += 1
            if i < n and source_line[i] == snippet_line[j]:
                reach[j + 1].add(i + 1)
    return n in reach[m]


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


def _check_ref(fid, field, ref, target_root, problems, commit=None):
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
    if commit is not None:
        ref_text = _commit_text(target_root, commit, ref_path)
    else:
        ref_abs = _real_under(target_root, ref_path)
        ref_text = _read_source(ref_abs) if ref_abs is not None and os.path.isfile(ref_abs) else None
    if ref_text is None:
        where = "at commit" if commit is not None else "under target root"
        problems.append("%s: %s: cited file %r does not exist %s" % (fid, field, ref_path, where))
        return
    line_count = len(_split_lines(ref_text))
    if ref_line < 1 or ref_line > line_count:
        problems.append(
            "%s: %s: line %d does not exist in %r (%d lines)"
            % (fid, field, ref_line, ref_path, line_count)
        )


def _fid(finding):
    return finding.get("id") if isinstance(finding.get("id"), str) else "<missing id>"


def check_finding(finding, target_root, problems):
    fid = _fid(finding)

    file_rel = finding.get("file")
    if not isinstance(file_rel, str):
        problems.append("%s: file: missing or not a string" % fid)
        return
    commit = finding.get("commit")
    if commit is not None:
        source_text = _commit_text(target_root, commit, file_rel)
        if source_text is None:
            problems.append("%s: file: %r does not exist at commit %r" % (fid, file_rel, commit))
            return
    else:
        file_abs = _real_under(target_root, file_rel)
        if file_abs is None or not os.path.isfile(file_abs):
            problems.append("%s: file: %r does not exist under target root" % (fid, file_rel))
            return
        source_text = _read_source(file_abs)
    source_line_count = len(_split_lines(source_text))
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
        _check_ref(fid, field, finding.get(field), target_root, problems, commit)


def _read_lines(target_root, rel, commit=None):
    """Return the lines of rel under target_root (at commit if given), or None if it is outside the root or unreadable."""
    if commit is not None:
        text = _commit_text(target_root, commit, rel)
        return None if text is None else _split_lines(text)
    try:
        full = _real_under(target_root, rel)
        if full is None or not os.path.isfile(full):
            return None
        return _split_lines(_read_source(full))
    except OSError:
        return None


def _split_ref(ref):
    """Return (path, line) for a `path:line` string, else None."""
    if not isinstance(ref, str) or ":" not in ref:
        return None
    path, _, line_text = ref.rpartition(":")
    try:
        return path, int(line_text)
    except ValueError:
        return None


def _merged(ranges):
    """Return the (first, last) ranges in order, with any that overlap or touch joined."""
    out = []
    for first, last in sorted(ranges):
        if out and first <= out[-1][1] + 1:
            out[-1][1] = max(out[-1][1], last)
        else:
            out.append([first, last])
    return out


def _printable(text):
    """Return a source line fit for an agent brief: C0 controls except tab become U+FFFD, a line past MAX_LINE is cut."""
    text = text.translate(CONTROLS)
    if len(text) > MAX_LINE:
        # chr(0x2026) is an ellipsis, spelled out so this file stays ASCII
        text = "%s%s[+%d chars]" % (text[:MAX_LINE], chr(0x2026), len(text) - MAX_LINE)
    return text


def _cited_ranges(finding, target_root, radius):
    """Return {path: (lines or None, [(first, last), ...])}: unmerged windows around the refs and span, clipped to each file."""
    points = filter(None, (_split_ref(finding.get("source_ref")), _split_ref(finding.get("sink_ref"))))
    cited = [(path, line, line) for path, line in points]
    file_rel = finding.get("file")
    ends = [n for n in (finding.get("line_start"), finding.get("line_end")) if isinstance(n, int)]
    if isinstance(file_rel, str) and ends:
        cited.append((file_rel, min(ends), max(ends)))
    # shortcut: files are keyed by cited path with backslashes read as separators, so ./a.py and a.py stay apart; key by real path if that matters
    files = {}
    for path, first, last in cited:
        key = path.replace(chr(92), "/")
        if key not in files:
            files[key] = (_read_lines(target_root, key, finding.get("commit")), [])
        lines, ranges = files[key]
        if lines is None:
            continue
        # the checks already report a line past the end: clip the citation to the file, or skip it if none of it is there
        first, last = max(first, 1), min(last, len(lines))
        if first <= last:
            ranges.append((max(1, first - radius), min(len(lines), last + radius)))
    return files


def windows_for_finding(finding: dict, target_root: str, radius: int = DEFAULT_RADIUS) -> str:
    """Return numbered windows around source_ref, sink_ref and the line_start..line_end span, overlapping or touching ones merged."""
    blocks = []
    for path, (lines, ranges) in _cited_ranges(finding, target_root, radius).items():
        for first, last in _merged(ranges):
            numbered = ["%5d| %s" % (n, _printable(lines[n - 1])) for n in range(first, last + 1)]
            blocks.append("\n".join(["### %s:%d-%d" % (path, first, last)] + numbered))
    return "\n\n".join(blocks)


def skip_set(skip_ids, restored, findings):
    """The skip-file ids s10 may still skip: restored records whose also_seen_at s7 left unchanged (cross-run.md s5)."""
    before = {r["id"]: r.get("also_seen_at") for r in restored if isinstance(r, dict) and isinstance(r.get("id"), str)}
    return {f["id"] for f in findings if isinstance(f, dict) and isinstance(f.get("id"), str)
            and f["id"] in skip_ids and f["id"] in before and f.get("also_seen_at") == before[f["id"]]}


def write_bundles(checked, target_root, out_dir, skip_ids=frozenset()):
    """Write the s10 bundles for [(finding, its violation lines)] into out_dir; return each group's ids."""
    by_file = {}
    for finding, problems in checked:
        if _fid(finding) in skip_ids and not problems:
            continue
        key = finding.get("file") if isinstance(finding.get("file"), str) else None
        by_file.setdefault(key, []).append((finding, problems))
    groups = [g[i:i + GROUP_MAX] for g in by_file.values() for i in range(0, len(g), GROUP_MAX)]
    os.makedirs(out_dir, exist_ok=True)
    for name in os.listdir(out_dir):
        if name.startswith("group-") and name.endswith(".json"):
            os.remove(os.path.join(out_dir, name))
    for k, group in enumerate(groups, 1):
        records, precheck, spans = [], [], {}
        for finding, problems in group:
            precheck += problems or ["%s: pre-check passed (checks 1 and 10)" % _fid(finding)]
            if finding.get("commit") is not None:
                records.append(dict(finding, commit_check="fail" if problems else "pass"))
                continue
            records.append(finding)
            for path, (_, ranges) in _cited_ranges(finding, target_root, DEFAULT_RADIUS).items():
                spans.setdefault(path, []).extend(ranges)
        ranges = [{"path": p, "start": a, "end": b} for p, rs in spans.items() for a, b in _merged(rs)]
        with open(os.path.join(out_dir, "group-%d.json" % k), "w", encoding="utf-8") as fh:
            json.dump({"findings": records, "precheck": precheck, "ranges": ranges}, fh, indent=2)
    return [[_fid(f) for f, _ in group] for group in groups]


def _window_section(finding, target_root, radius):
    """Return the `## <id>` header followed by the finding's windows."""
    fid = _fid(finding)
    text = windows_for_finding(finding, target_root, radius)
    return "## %s\n%s" % (fid, text) if text else "## %s" % fid


def _parse_args(argv):
    """Return (findings_path, target_root, radius, bundle_dir, skip_ids_path, s5_path), unset ones None; ValueError on bad usage."""
    if len(argv) < 3:
        raise ValueError("missing arguments")
    flags = argv[3:]
    if not flags:
        return argv[1], argv[2], None, None, None, None
    if flags[0] == "--write-bundles":
        opts = dict(zip(flags[::2], flags[1::2]))
        if len(flags) % 2 or len(opts) != len(flags) // 2 or set(opts) - {"--write-bundles", "--skip-ids", "--restored"}:
            raise ValueError("unknown arguments")
        return argv[1], argv[2], None, opts["--write-bundles"], opts.get("--skip-ids"), opts.get("--restored")
    if flags[0] != "--windows" or len(flags) > 2:
        raise ValueError("unknown arguments")
    if len(flags) == 1:
        return argv[1], argv[2], DEFAULT_RADIUS, None, None, None
    if not (flags[1].isascii() and flags[1].isdigit()):
        raise ValueError("radius must be a non-negative integer")
    return argv[1], argv[2], int(flags[1]), None, None, None


def main(argv):
    try:
        findings_path, target_root, radius, bundle_dir, skip_path, s5_path = _parse_args(argv)
    except ValueError:
        print(USAGE, file=sys.stderr)
        return 2
    # a narrow stdout (cp1252 on a Windows pipe) cannot carry arbitrary ids, paths or source text
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    try:
        with open(findings_path, encoding="utf-8") as fh:
            doc = json.load(fh)
        skip_ids, s5 = [], {}
        if skip_path is not None:
            with open(skip_path, encoding="utf-8") as fh:
                skip_ids = json.load(fh)
        if s5_path is not None:
            with open(s5_path, encoding="utf-8") as fh:
                s5 = json.load(fh)
    except (OSError, ValueError, RecursionError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2

    if not isinstance(doc, dict) or not isinstance(doc.get("findings"), list):
        print("error: %s has no findings[] array" % findings_path, file=sys.stderr)
        return 2
    if not isinstance(skip_ids, list) or not isinstance(s5, dict) or not isinstance(s5.get("restored", []), list):
        print("error: --skip-ids needs a JSON list, --restored an s5.json with a restored list", file=sys.stderr)
        return 2
    findings = doc["findings"]

    problems = []
    sections = []
    checked = []
    try:
        for finding in findings:
            if not isinstance(finding, dict):
                problems.append("<unknown>: finding entry is not an object")
                continue
            mine = []
            check_finding(finding, target_root, mine)
            problems += mine
            checked.append((finding, mine))
            if radius is not None:
                sections.append(_window_section(finding, target_root, radius))
        if bundle_dir is not None:
            skip = skip_set({i for i in skip_ids if isinstance(i, str)}, s5.get("restored", []), findings)
            groups = write_bundles(checked, target_root, bundle_dir, skip)
    except OSError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2

    if bundle_dir is not None:
        for line in problems:
            print(line)
        for k, ids in enumerate(groups, 1):
            print("group-%d: %s" % (k, " ".join(ids)))
        return 1 if problems else 0
    if problems:
        for line in problems:
            print(line)
        print("\n%d violation(s)" % len(problems))
        status = 1
    else:
        print("OK: %d finding(s) checked against source under %s" % (len(findings), target_root))
        status = 0
    if sections:
        print("\n" + "\n\n".join(sections))
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv))
