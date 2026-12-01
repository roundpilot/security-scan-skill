#!/usr/bin/env python3
"""Mask credential-shaped values with [REDACTED] in the two forms agents/s4.md defines.

A quoted literal holding a credential loses its whole contents (a JSON-escaped \\"...\\" one too); an
unquoted value loses the rest of the line after the = or : that precedes it, unless that value is
code (a call, subscript, quote, attribute access or operator expression) or follows a comparison.
A PEM block, or a JSON-escaped one inside a string, is kept as its opening line only.
"""
from __future__ import annotations

import re

MARK = "[REDACTED]"
UNQUOTED_TOKEN = r"[^\s\"'`()\[\]{}#][^\s\"'`()\[\]{}]*"  # one value token, not a comment or code; the snippet check shares it
_SENS = r"[\w.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|authorization|bearer)[\w.-]*"
_ASSIGN = re.compile(_SENS + r"""(["']?)\s*(:=|=>|===?|!==?|[:=])\s*""", re.I)
_LITERAL = re.compile(r"""(["'])((?:\\.|(?!\1).)*)\1""")
_ESCAPED = re.compile(r'\\"((?:(?!\\").)*)\\"')
_TOKEN = re.compile(UNQUOTED_TOKEN)
_ATTR = re.compile(r"[A-Za-z_$][\w$]*(?:\??\.[A-Za-z_$][\w$]*)+")
_OPERATOR = re.compile(r"[-+*/%<>=!&|^?:~]+")
_KEYWORDS = {"await", "new", "yield", "typeof", "lambda", "not", "function", "async"}
_SHAPE = re.compile(
    r"gh[pousr]_[A-Za-z0-9]{20,}|sk_(?:live|test)_[A-Za-z0-9]{8,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|eyJ[\w-]{10,}\.[\w-]{10,}\.[\w-]*|[a-z][a-z0-9+.-]*://[^\s/:@\"']+:[^\s/@\"']+@")
_PEM_BEGIN = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
_PEM_LINE = re.compile(r"[A-Za-z0-9+/=]*|[A-Za-z][A-Za-z0-9-]*:(?:\s.*)?")
_PEM_BODY = re.compile(r"[A-Za-z0-9+/=]+")
_PEM_END = re.compile(r"-----END [A-Z ]*PRIVATE KEY-----")
# a PEM written on one line with \n escapes (JSON): its body up to the END marker, else up to the closing quote
_PEM_INLINE = re.compile(r'(-----BEGIN [A-Z ]*PRIVATE KEY-----)\\[rn](?=(?:\\[rn])*[A-Za-z0-9+/=])'
                         r'(?:.*?-----END [A-Z ]*PRIVATE KEY-----|(?:\\.|[^"\\])*)')
_PEM_ESCAPED = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----\\[rn]")
_ASSIGN_END = re.compile(r"[:=]\s*$")


def _expression(value: str) -> bool:
    """True when an unquoted value is code: a call, subscript, quote, attribute access or operator expression."""
    parts = value.split()
    head = parts[0] if parts else ""
    return (not _TOKEN.fullmatch(head) or bool(_ATTR.fullmatch(head.rstrip(";,"))) or head in _KEYWORDS
            or len(parts) > 2 and bool(_OPERATOR.fullmatch(parts[1])))


def _mask_assignments(line: str) -> tuple[str, int]:
    n, pos = 0, 0
    while True:
        m = _ASSIGN.search(line, pos)
        if not m:
            return line, n
        end = m.end()
        quote = line[end:end + 1]
        escaped = _ESCAPED.match(line, end)
        if escaped:
            if escaped.group(1) in ("", MARK):
                pos = escaped.end()
                continue
            line = line[:escaped.start(1)] + MARK + line[escaped.end(1):]
            pos = escaped.start(1) + len(MARK) + 2
        elif quote in ("'", '"'):
            close = _LITERAL.match(line, end)
            if close is None:
                pos = end
                continue
            if close.group(2) in ("", MARK):
                pos = close.end()
                continue
            line = line[:end + 1] + MARK + line[close.end() - 1:]
            pos = end + 1 + len(MARK) + 1
        else:
            before, rest = line[:m.start()], line[end:]
            # an unquoted value counts only outside a quoted literal, after an assignment, and when it is not code
            if (not m.group(1) and (before.count('"') % 2 or before.count("'") % 2)
                    or m.group(2) not in (":", "=", ":=") or rest.strip() in ("", MARK)
                    or _expression(rest.split(" #")[0].strip())):
                pos = end
                continue
            line = line[:end] + MARK
            pos = len(line)
        n += 1


def _mask_shapes(line: str) -> tuple[str, int]:
    n = 0
    for lit in list(_LITERAL.finditer(line))[::-1]:
        if _SHAPE.search(lit.group(2)):
            line = line[:lit.start(2)] + MARK + line[lit.end(2):]
            n += 1
    m = _SHAPE.search(line)
    if m:
        prefix = line[:m.start()]
        # an unquoted token after = or : takes the rest of the line with it
        line = prefix + MARK + ("" if _ASSIGN_END.search(prefix) else line[m.end():])
        n += 1
    return line, n


def mask_credentials(text: str) -> tuple[str, int]:
    """Return (masked text, number of masks applied)."""
    lines = text.splitlines(keepends=True)
    out, count, i = [], 0, 0
    while i < len(lines):
        line, inline = _PEM_INLINE.subn(r"\1", lines[i])
        i += 1
        count += inline
        if _PEM_BEGIN.search(line) and not _PEM_ESCAPED.search(line):
            out.append(line)
            # an END line before the next opening line closes the block, whatever lies between
            j = i
            while j < len(lines) and not _PEM_END.search(lines[j]) and not _PEM_BEGIN.search(lines[j]):
                j += 1
            if j < len(lines) and _PEM_END.search(lines[j]):
                j += 1
            else:
                # no END: the run of blank, header and body lines is a block through its last body line, if it has one
                j = k = i
                while k < len(lines) and _PEM_LINE.fullmatch(lines[k].strip()):
                    if _PEM_BODY.fullmatch(lines[k].strip()):
                        j = k + 1
                    k += 1
            if j > i:
                count += 1
                i = j
            continue
        body = line.rstrip("\r\n")
        eol = line[len(body):]
        body, a = _mask_assignments(body)
        body, b = _mask_shapes(body)
        out.append(body + eol)
        count += a + b
    return "".join(out), count


# structural fields never masked: ids, paths, refs and verdicts, which a mask would corrupt
RAW_FIELDS = frozenset({
    "id", "file", "line_start", "line_end", "source_ref", "sink_ref", "sink_symbol", "cwe",
    "vuln_class", "lens", "threat_ids", "commit", "secret_hash8", "also_seen_at",
    "cited_file_hashes", "moved_from", "status", "first_seen_run", "duplicate_of", "reason_code",
    "rejected_at_stage", "cvss_vector", "verdict", "verified", "verified_by", "file_refs"})


def _mask_shapes_only(value):
    """Mask token shapes (ghp_, sk_live_, AKIA...) in a structural value, keys untouched; (masked, count)."""
    if isinstance(value, str):
        return _SHAPE.subn(MARK, value)
    if isinstance(value, list):
        pairs = [_mask_shapes_only(x) for x in value]
        return [p[0] for p in pairs], sum(p[1] for p in pairs)
    if isinstance(value, dict):
        pairs = {k: _mask_shapes_only(v) for k, v in value.items()}
        return {k: p[0] for k, p in pairs.items()}, sum(p[1] for p in pairs.values())
    return value, 0


def mask_record(value):
    """Mask every string in value, dict keys too; RAW_FIELDS values, and a correction's was/now of one, lose
    token shapes only. Returns (masked, count)."""
    if isinstance(value, str):
        return mask_credentials(value)
    if isinstance(value, list):
        pairs = [mask_record(x) for x in value]
        return [p[0] for p in pairs], sum(p[1] for p in pairs)
    if isinstance(value, dict):
        field = value.get("field")
        raw = RAW_FIELDS | ({"was", "now"} if isinstance(field, str)
                            and field.strip("`").split(".")[0] in RAW_FIELDS else set())
        out, count = {}, 0
        for k, v in value.items():
            nk, n = mask_credentials(k) if isinstance(k, str) else (k, 0)
            out[nk], m = _mask_shapes_only(v) if isinstance(k, str) and k in raw else mask_record(v)
            count += n + m
        return out, count
    return value, 0


def looks_unredacted(text: str) -> bool:
    """True when mask_credentials would still change the text."""
    return mask_credentials(text)[1] > 0
