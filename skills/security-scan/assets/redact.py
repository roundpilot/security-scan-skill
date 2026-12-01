#!/usr/bin/env python3
"""Mask credential values with [REDACTED] in the only two forms the snippet check accepts (agents/s4.md).

Literal form: the whole contents of one quoted literal, quotes and prefix kept. Token form: one
whitespace-free token. What is masked depends on the file type:
- config files (.env*, .ini, .cfg, .conf, .properties, .yaml/.yml, .toml, .json, docker-compose*, .npmrc,
  .pypirc, .netrc, .htpasswd, Dockerfile ENV/ARG lines): a sensitive key's quoted value, or its unquoted
  value when that is one token (a value of several tokens is left);
- code (any other file, or none known): a quoted literal assigned or compared to a sensitive name; an
  unquoted value is an expression and stays (shell scripts: NAME=value at a command's start is a string);
- docs (.md, .rst, .txt, .adoc) and prose fields: as code, plus the first token after NAME= or NAME:;
- everywhere: NAME=token or NAME: token inside a quoted literal, credential shapes (literal form inside a
  literal, token form outside), PEM blocks (kept as their opening line), and multi-line values under a
  sensitive name (YAML block and plain scalars, a bracket's string-literal lines, triple-quoted strings).
literal_spans and token_ok define both forms for the masker and for check_snippets_match_source.py.
"""
from __future__ import annotations

import os
import re

MARK = "[REDACTED]"
_CORE = (r"(?:password|passwd|passphrase|pwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key"
         r"|client[_-]?secret|credential|bearer|authorization|auth(?![A-Za-z])|(?-i:[Aa]uth(?=[A-Z])))")
_NAME = re.compile(r"(?<![\w.$-])[\w.$-]*%s[\w.$-]*" % _CORE, re.I)
# code: an annotation (`name: str =`, Go `name string =`) may sit between the name and `=`
_OP_CODE = re.compile(r"\]?(?:\s*:\s*[A-Za-z_][\w.\[\]<>|?]*(?=\s*=(?![=>]))|[ \t]+[A-Za-z_][\w.\[\]]*(?=[ \t]*=(?![=>])))?"
                      r"[ \t]*(?P<op>:=|===|!==|==|!=|=>|=|:(?!:)|,)[ \t]*")
_OP_PLAIN = re.compile(r"\]?[ \t]*(?P<op>:=|=(?![=>])|:(?!:))[ \t]*")
_INNER_OP = re.compile(r"[ \t]*(?::=|=|:(?!:))[ \t]*")
_SHAPE = re.compile(
    r"gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|[sr]k_(?:live|test)_[A-Za-z0-9]{8,}"
    r"|sk-(?=[A-Za-z0-9_-]*\d)[A-Za-z0-9_-]{20,}|A[KS]IA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|eyJ[\w-]{10,}\.[\w-]{10,}\.[\w-]*|[a-z][a-z0-9+.-]*://[^\s/:@\"']+:[^\s/@\"']+@")
_PEM_BEGIN = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
_PEM_LINE = re.compile(r"[A-Za-z0-9+/=]*|[A-Za-z][A-Za-z0-9-]*:(?:\s.*)?")
_PEM_BODY = re.compile(r"[A-Za-z0-9+/=]+")
_PEM_END = re.compile(r"-----END [A-Z ]*PRIVATE KEY-----")
# a PEM written on one line with \n escapes (JSON): its body up to the END marker, else up to the closing quote
_PEM_INLINE = re.compile(r'(-----BEGIN [A-Z ]*PRIVATE KEY-----)\\[rn](?=(?:\\[rn])*[A-Za-z0-9+/=])'
                         r'(?:.*?-----END [A-Z ]*PRIVATE KEY-----|(?:\\.|[^"\\])*)')
_PEM_ESCAPED = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----\\[rn]")
_PEM_IN = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----\\[rn](?=(?:\\[rn])*[A-Za-z0-9+/=])")
_PH = (r"%(?:\([\w.]*\))?[-#0 +]*\d*(?:\.\d+)?[a-zA-Z]|(?<!\$)\{[^{}]*\}|\$\{[\w.]+\}|\{\{[^{}]*\}\}"
       r"|\$[A-Z_][A-Z0-9_]*(?![\w$])")
# a name that is a file name (secrets.py:3, "auth.py") names no credential
_FILE = re.compile(r".+\.(?:py|js|ts|jsx|tsx|go|java|rb|php|cs|kt|rs|sh|json|ya?ml|toml|ini|cfg|conf|env|md|txt"
                   r"|xml|html?|pem|key)", re.I)
_BEARER = r"\bBearer[ \t]+(?=[A-Za-z0-9._~+/=-]{8})"
_PLACEHOLDER = re.compile(r"(?:(?:Bearer|Basic|Token|Digest)\b)?(?:\s|%s)*" % _PH, re.I)
_SQL_PLACEHOLDER = re.compile(r"(?:%s|\?|:[A-Za-z_]\w*|\$\d+|@[A-Za-z_]\w*)+" % _PH)
_SCHEME = re.compile(r"Bearer|Basic|Token|Digest", re.I)
_BLOCK = re.compile(r"[|>][-+]?\d*")
_MAPPING = re.compile(r"\s*(?:-\s+)?(?:\"[^\"]*\"|'[^']*'|[^\s#'\"-][^#]*?)\s*:(?:\s|$)")
_SHELL = re.compile(r"(?:^|[;&|]\s*|\bexport\s+)\s*(%s)=(?=\S)" % _NAME.pattern, re.I)
_PREFIXES = {"b", "r", "u", "f", "rb", "br", "fr", "rf"}
_CONFIG_EXT = {".ini", ".cfg", ".conf", ".properties", ".yaml", ".yml", ".toml", ".json"}
_CONFIG_NAMES = {".npmrc", ".pypirc", ".netrc", "_netrc", ".htpasswd"}
_DOC_EXT = {".md", ".rst", ".txt", ".adoc"}
_SHELL_EXT = {".sh", ".bash", ".zsh", ".ksh"}


def _kind(path):
    """code, config, netrc, htpasswd, dockerfile, shell or prose, from a file path (None: code)."""
    if not isinstance(path, str) or not path:
        return "code"
    name = path.replace("\\", "/").rsplit("/", 1)[-1].lower()
    ext = os.path.splitext(name)[1]
    if name in (".netrc", "_netrc", ".htpasswd"):
        return name.strip("._")
    if (name.startswith((".env", "docker-compose")) or ext in _CONFIG_EXT or ext == ".env"
            or name in _CONFIG_NAMES):
        return "config"
    if name.startswith("dockerfile") or ext == ".dockerfile":
        return "dockerfile"
    return "prose" if ext in _DOC_EXT else "shell" if ext in _SHELL_EXT else "code"


def _close(line, i, quote, escapes=True):
    """Index of the closing quote of a literal whose contents start at i, or -1."""
    while i < len(line):
        if escapes and line[i] == "\\":
            i += 2
        elif line.startswith(quote, i):
            if quote == '"' and not escapes and line.startswith('""', i):  # C# verbatim doubles its quotes
                i += 2
                continue
            return i
        else:
            i += 1
    return -1


def literal_spans(line):
    """(start, contents start, contents end, end, nested) of each quoted literal in one line: '…', "…", '''…''',
    \"\"\"…\"\"\", `…` with an optional b/r/u/f/rb/br/fr prefix, C#'s @"…", and \\"…\\" (escaped JSON, also nested
    inside another literal). A triple-quoted or backtick literal left open runs to the end of the line."""
    out, i, n = [], 0, len(line)
    while i < n:
        c = line[i]
        if c == "\\":
            close = next(_escaped_quotes(line, i + 2, n), -1) if line.startswith('\\"', i) else -1
            if close >= 0:
                out.append((i, i + 2, close, close + 2, False))
            i = close + 2 if close >= 0 else i + 2
            continue
        if c not in "\"'`":
            i += 1
            continue
        k = i
        while k > 0 and line[k - 1].isalpha():
            k -= 1
        word = line[k:i]
        if (word and word.lower() not in _PREFIXES) or (k > 0 and (line[k - 1].isalnum() or line[k - 1] == "_")):
            i += 1
            continue
        if c == '"' and i > 0 and line[i - 1] == "@":
            close = _close(line, i + 1, '"', escapes=False)
            if close < 0:
                i += 1
                continue
            out.append((i - 1, i + 1, close, close + 1, False))
            i = close + 1
            continue
        quote = c * 3 if c != "`" and line.startswith(c * 3, i) else c
        close = _close(line, i + len(quote), quote)
        if close < 0 and len(quote) == 1 and c != "`":
            i += 1
            continue
        start, cs = k, i + len(quote)
        ce, end = (n, n) if close < 0 else (close, close + len(quote))
        out.append((start, cs, ce, end, False))
        quotes = list(_escaped_quotes(line, cs, ce))
        out += [(a, a + 2, b, b + 2, True) for a, b in zip(quotes[::2], quotes[1::2])]
        i = end
    return out


def _escaped_quotes(line, a, b):
    """Positions of the \\" escapes in line[a:b], in order; in \\\\" the quote is not escaped."""
    i = line.find("\\", a, b)
    while 0 <= i < b - 1:
        if line[i + 1] == '"':
            yield i
        i = line.find("\\", i + 2, b)


def _inner(spans, pos):
    """The innermost literal whose contents hold pos, or None."""
    best = None
    for sp in spans:
        if sp[1] <= pos < sp[2] and (best is None or sp[1] >= best[1]):
            best = sp
    return best


def token_ok(line, s, e, spans):
    """True when line[s:e] may stand as one token for [REDACTED]: whitespace-free; outside a literal it starts at
    the line's start or after whitespace, `=`, `:` or a literal, and ends at whitespace, the end or a literal;
    inside one it follows `=` or `:` and ends at whitespace or the literal's end."""
    if not 0 <= s < e <= len(line) or any(ch.isspace() for ch in line[s:e]):
        return False
    if any(sp[2] <= s < sp[3] for sp in spans):  # starts on a closing quote
        return False
    if any(sp[0] < e < sp[3] and not sp[1] <= s < sp[2] for sp in spans):  # ends inside a literal it is not in
        return False
    inner = _inner(spans, s)
    if inner is not None:
        return (re.search(r"[=:][ \t]*$", line[inner[1]:s]) is not None and e <= inner[2]
                and (e == inner[2] or line[e].isspace() or line.startswith('\\"', e)))
    return ((s == 0 or line[s - 1].isspace() or line[s - 1] in "=:" or any(sp[3] == s for sp in spans))
            and (e == len(line) or line[e].isspace() or any(sp[0] == e for sp in spans)))


def _runs(line, spans):
    """(start, end) of each whitespace-free run outside literals, cut where a literal starts or ends."""
    tops = sorted((sp[0], sp[3]) for sp in spans if not sp[4])
    out = []
    for m in re.finditer(r"\S+", line):
        pos, e = m.span()
        for a, b in tops:
            if b <= pos or a >= e:
                continue
            if a > pos:
                out.append((pos, a))
            pos = max(pos, b)
        if pos < e:
            out.append((pos, e))
    return out


def _placeholder(text, sql=False):
    """True for a format or template placeholder (%s, {name}, ${NAME}, {{ x }}; ?, :name, $1 in SQL)."""
    return bool((_SQL_PLACEHOLDER if sql else _PLACEHOLDER).fullmatch(text))


def _bracket_end(line, i, spans):
    """Index just past the bracket that closes the one at i, or the line's end."""
    depth, j = 0, i
    while j < len(line):
        sp = next((x for x in spans if x[0] == j), None)
        if sp is not None:
            j = sp[3]
            continue
        depth += {"(": 1, "[": 1, "{": 1, ")": -1, "]": -1, "}": -1}.get(line[j], 0)
        j += 1
        if depth == 0:
            return j
    return j


def _names(line, a=0, b=None):
    """Sensitive names in line[a:b] that are not file names."""
    return (m for m in _NAME.finditer(line, a, len(line) if b is None else b) if not _FILE.fullmatch(m.group()))


def _keys(line, spans, op_re):
    """(name match, op match, key literal or None) for each sensitive name outside a literal or forming a whole
    quoted key."""
    for m in _names(line):
        sp = _inner(spans, m.start())
        if sp is not None and (m.start(), m.end()) != (sp[1], sp[2]):
            continue
        op = op_re.match(line, sp[3] if sp is not None else m.end())
        if op:
            yield m, op, sp


def _edits(line, kind):
    """(start, end) spans of line to replace with the mark."""
    spans = literal_spans(line)
    tops = [sp for sp in spans if not sp[4]]
    edits = []

    def lit(sp, sql=False):
        body = line[sp[1]:sp[2]]
        if body and body != MARK and not _placeholder(body, sql):
            edits.append((sp[1], sp[2]))

    def tok(s, e):
        if e > s and line[s:e] != MARK:
            edits.append((s, e))

    def run_from(s):
        for a, b in _runs(line, spans):
            if a <= s < b:
                return b
        return s

    # rule 4: a credential shape; a literal holding one loses its whole contents
    for m in list(_SHAPE.finditer(line)) + list(_PEM_IN.finditer(line)):
        sp = _inner(spans, m.start())
        if sp is not None:
            edits.append((sp[1], sp[2]))
            continue
        a, b = next(((a, b) for a, b in _runs(line, spans) if a <= m.start() < b), (m.start(), m.end()))
        # the token starts after the run's first `=` or `:` before the shape, so `KEY=` stays
        cuts = [x for x in (line.find("=", a, m.start()), line.find(":", a, m.start())) if x >= 0]
        tok(min(cuts) + 1 if cuts else a, b)
    # rule 3: NAME=token or NAME: token inside a literal; an auth scheme takes the whole literal
    for sp in spans:
        if re.search(_BEARER, line[sp[1]:sp[2]], re.I):
            lit(sp)
            continue
        for m in _names(line, sp[1], sp[2]):
            op = _INNER_OP.match(line, m.end(), sp[2])
            if _inner(spans, m.start()) is not sp or not op:
                continue
            p = op.end()
            nested = next((x for x in spans if x[0] == p and x[4]), None)
            if nested is not None:
                lit(nested, sql=True)
                continue
            e = p
            while e < sp[2] and not line[e].isspace() and not line.startswith('\\"', e):
                e += 2 if line[e] == "\\" else 1
            e = min(e, sp[2])
            word, rest = line[p:e], line[e:sp[2]].split()
            if (not word or _placeholder(word.split("&")[0], sql=True)
                    or word.strip("\"'`(){}[],;+") in ("", MARK)):
                continue
            if _SCHEME.fullmatch(word):
                if rest and not _placeholder(rest[0]):
                    lit(sp)
            else:
                tok(p, e)
    line_kind = kind
    if kind == "dockerfile":
        line_kind = "config" if re.match(r"\s*(?:ENV|ARG)\s", line, re.I) else "code"
        legacy = re.match(r"\s*ENV\s+(%s)\s+(\S+)\s*$" % _NAME.pattern, line, re.I)
        if legacy and "=" not in legacy.group(1):
            tok(*legacy.span(2))
    config = line_kind in ("config", "netrc", "htpasswd")
    # rules 1 and 2: a sensitive key or name and its value
    for m, op, key in _keys(line, spans, _OP_PLAIN if config else _OP_CODE):
        v, o = op.end(), op.group("op")
        # a quoted name then a literal is a pair only as a call's first arguments: getenv("TOKEN", "default")
        if o == "," and not (key is not None and re.search(r"\w\(\s*$", line[:key[0]])):
            continue
        val = next((sp for sp in tops if sp[0] == v), None)
        if val is not None:
            lit(val)
            continue
        if o not in ("=", ":", ":=") or v >= len(line):
            continue
        if config:
            if kind == "dockerfile":
                tok(v, run_from(v))
                continue
            value = re.split(r"\s(?:#|//)", line[v:], 1)[0].rstrip()
            parts = value.split()
            if len(parts) == 1 and value not in ("(", "[", "{") and not _BLOCK.fullmatch(value) \
                    and not _placeholder(value):
                tok(v, v + len(value))
            elif len(parts) == 2 and _SCHEME.fullmatch(parts[0]) and not _placeholder(parts[1]):
                s = line.index(parts[1], v + len(parts[0]))
                tok(s, s + len(parts[1]))
        elif line[v] in "([" and line_kind in ("code", "prose", "shell"):
            close = _bracket_end(line, v, spans)
            for sp in tops:
                if v < sp[0] and sp[3] <= close:
                    lit(sp)
        elif line_kind == "prose":
            e = run_from(v)
            word = line[v:e]
            if _SCHEME.fullmatch(word):
                after = [r for r in _runs(line, spans) if r[0] > e]
                if after and not _placeholder(line[after[0][0]:after[0][1]]):
                    tok(*after[0])
            elif word not in ("(", "[", "{") and not _BLOCK.fullmatch(word) and not _placeholder(word):
                tok(v, e)
    if line_kind == "shell":
        for m in _SHELL.finditer(line):
            if _inner(spans, m.start(1)) is None and not any(sp[0] == m.end() for sp in spans):
                tok(m.end(), run_from(m.end()))
    if line_kind in ("config", "prose", "netrc", "htpasswd"):
        for m in re.finditer(_BEARER, line, re.I):
            if _inner(spans, m.start()) is None and not any(sp[0] == m.end() for sp in spans):
                tok(m.end(), run_from(m.end()))
    if line_kind == "netrc":
        for m in re.finditer(r"(?<!\S)password\s+(?=\S)", line):
            tok(m.end(), run_from(m.end()))
    if line_kind == "htpasswd":
        m = re.match(r"\s*[^\s:#][^:]*:(\S+)\s*$", line)
        if m:
            tok(*m.span(1))
    return edits


def _apply(line, edits):
    """line with each edit replaced by the mark (overlapping edits merged), and the count."""
    kept = []
    for s, e in sorted(set(edits), key=lambda x: (x[0], -x[1])):
        if kept and s < kept[-1][1]:
            kept[-1] = (kept[-1][0], max(kept[-1][1], e))
            continue
        kept.append((s, e))
    for s, e in reversed(kept):
        line = line[:s] + MARK + line[e:]
    return line, len(kept)


def _indent(line):
    return len(line) - len(line.lstrip())


def _literal_only(line):
    """True when line holds only quoted literals joined by commas or +, and maybe a trailing comment."""
    spans = [sp for sp in literal_spans(line) if not sp[4]]
    rest = "".join(ch if not any(sp[0] <= i < sp[3] for sp in spans) else "" for i, ch in enumerate(line))
    return bool(spans) and not re.sub(r"\s*(?:#|//).*$", "", rest).strip(" \t,+")


def value_lines(lines, i, kind):
    """(how, 0-based indices) of the lines after line i holding the multi-line value it opens under a sensitive
    name, or None: a YAML block scalar, a YAML plain scalar or sequence (config files), the string-literal lines
    of a `(` or `[`, or the lines of a triple-quoted or backtick string. A mapping is no value."""
    line = lines[i].rstrip("\r\n")
    spans = literal_spans(line)
    for m, op, _ in _keys(line, spans, _OP_PLAIN):
        v = op.end()
        opened = next((sp for sp in spans if sp[0] == v and sp[2] == sp[3] == len(line)), None)
        rest = re.split(r"\s(?:#|//)", " " + line[v:], 1)[0].strip()
        after = range(i + 1, len(lines))
        if opened is not None:
            quote = line[opened[0]:opened[1]].lstrip("bBrRuUfF")
            j = next((j for j in after if quote in lines[j]), len(lines) - 1)
            return ("triple", quote), list(range(i + 1, j + 1))
        if op.group("op") == ":" and _BLOCK.fullmatch(rest):
            held = []
            for j in after:
                if lines[j].strip() and _indent(lines[j]) <= _indent(line):
                    break
                if lines[j].strip():
                    held.append(j)
            return ("block", None), held
        if rest in ("(", "["):
            closer = ")" if rest == "(" else "]"
            j = next((j for j in after if lines[j].strip().startswith(closer)), len(lines))
            return ("strings", None), [k for k in range(i + 1, j) if _literal_only(lines[k].rstrip("\r\n"))]
        if not rest and op.group("op") == ":" and kind == "config":
            held = []
            for j in after:
                if lines[j].strip() and _indent(lines[j]) <= _indent(line):
                    break
                if lines[j].strip():
                    held.append(j)
            if not held or _MAPPING.match(lines[held[0]]):
                return None
            if lines[held[0]].lstrip().startswith("- "):
                return ("seq", None), [j for j in held if lines[j].lstrip().startswith("- ")
                                       and not _MAPPING.match(lines[j])]
            return ("plain", None), held
    return None


def _value_edits(line, how):
    """Edits that mask a multi-line value's line: its literals' contents and its other runs."""
    spans = literal_spans(line)
    tops = [sp for sp in spans if not sp[4]]
    if how[0] == "strings":
        return [(sp[1], sp[2]) for sp in tops if sp[2] > sp[1] and line[sp[1]:sp[2]] != MARK]
    limit = line.find(how[1]) if how[0] == "triple" and how[1] in line else len(line)
    edits = [(sp[1], sp[2]) for sp in tops if sp[0] < limit and sp[2] > sp[1] and line[sp[1]:sp[2]] != MARK]
    runs = [r for r in _runs(line, spans) if r[0] < limit and line[r[0]:r[1]] != MARK]
    if how[0] == "seq" and runs and line[runs[0][0]:runs[0][1]] == "-":
        runs = runs[1:]
    return edits + runs


def _pem_inline(line):
    """line with each \\n-escaped PEM that no closed literal holds cut to its opening marker, and the count."""
    spans = literal_spans(line)
    hits = [m for m in _PEM_INLINE.finditer(line) if not any(sp[1] <= m.start() < sp[2] < sp[3] for sp in spans)]
    for m in reversed(hits):
        line = line[:m.start()] + m.group(1) + line[m.end():]
    return line, len(hits)


def mask_credentials(text: str, path=None, prose: bool = False) -> tuple[str, int]:
    """Return (masked text, number of masks applied); path picks the file type's rules, prose the prose rules."""
    kind = "prose" if prose else _kind(path)
    lines = text.splitlines(keepends=True)
    out, count, i, pending = [], 0, 0, {}
    while i < len(lines):
        line, inline = _pem_inline(lines[i])
        count += inline
        if _PEM_BEGIN.search(line) and not _PEM_ESCAPED.search(line):
            i += 1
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
        edits = _value_edits(body, pending[i]) if i in pending else _edits(body, kind)
        if i not in pending:
            opened = value_lines(lines, i, kind)
            if opened:
                pending.update((j, opened[0]) for j in opened[1])
        body, n = _apply(body, edits)
        out.append(body + line[len(line.rstrip("\r\n")):])
        count += n
        i += 1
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


def mask_record(value, path=None):
    """Mask every string in value, dict keys too: code_snippet (and a code_snippet correction's was/now) by the
    rules of the record's `file` (path when it has none), other strings as prose; RAW_FIELDS values, and a
    correction's was/now of one, lose token shapes only. Returns (masked, count)."""
    if isinstance(value, str):
        return mask_credentials(value, prose=True)
    if isinstance(value, list):
        pairs = [mask_record(x, path) for x in value]
        return [p[0] for p in pairs], sum(p[1] for p in pairs)
    if isinstance(value, dict):
        path = value["file"] if isinstance(value.get("file"), str) else path
        field = value.get("field")
        root = field.strip("`").split(".")[0] if isinstance(field, str) else None
        raw = RAW_FIELDS | ({"was", "now"} if root in RAW_FIELDS else set())
        code = {"code_snippet"} | ({"was", "now"} if root == "code_snippet" else set())
        out, count = {}, 0
        for k, v in value.items():
            nk, n = mask_credentials(k, prose=True) if isinstance(k, str) else (k, 0)
            if isinstance(k, str) and k in raw:
                out[nk], m = _mask_shapes_only(v)
            elif k in code and isinstance(v, str):
                out[nk], m = mask_credentials(v, path)
            else:
                out[nk], m = mask_record(v, path)
            count += n + m
        return out, count
    return value, 0


def looks_unredacted(text: str, path=None, prose: bool = False) -> bool:
    """True when mask_credentials would still change the text."""
    return mask_credentials(text, path, prose)[1] > 0
