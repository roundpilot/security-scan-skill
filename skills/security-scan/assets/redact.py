#!/usr/bin/env python3
"""Mask credential values with [REDACTED] by file type; the snippet check compares snippets with this output."""
from __future__ import annotations

import bisect
import functools
import os
import re

MARK = "[REDACTED]"
# a name is sensitive by its last word: a credential noun, or `key` after a credential word
_NOUNS = {"password", "passwd", "pwd", "pass", "passphrase", "secret", "token", "credential", "credentials", "pin",
          "apikey"}
_KEY_PREFIXES = {"api", "secret", "private", "access", "signing", "encryption", "app", "master", "client", "auth",
                 "license", "session", "jwt", "hmac", "ssh", "gpg", "deploy", "webhook"}
_WORDS = re.compile(r"[A-Z]+(?![a-z])\d*|[A-Z]?[a-z]+\d*|\d+")
_IDENT = re.compile(r"(?<![\w.$-])[\w.$-]+")
# code: an annotation (`name: str =`, `name: &str =`, Go `name string =`) or `[]` may sit between name and `=`
_OP_CODE = re.compile(r"(?:\[\w*\])?\]?(?:\s*:\s*[^=;,(){}\"`\n]{1,60}?(?=\s*=(?![=>]))"
                      r"|[ \t]+[A-Za-z_][\w.\[\]]*(?=[ \t]*=(?![=>])))?"
                      r"[ \t]*(?P<op>:=|===|!==|==|!=|=>|=|:(?!:))[ \t]*")
_OP_PLAIN = re.compile(r"\]?[ \t]*(?P<op>:=|=(?![=>])|:(?!:))[ \t]*")
_OP_PROSE = re.compile(r"[*_~]*[ \t]*(?P<op>:=|=(?![=>])|:(?!:))[ \t]*")
_INNER_OP = re.compile(r"(?:\\?[\"'])?[ \t]*(?::=|=|:(?!:))[ \t]*")
_FALLBACK = re.compile(r"[\])]*[ \t]*(?:or\b|\|\||\?\?)[ \t]*")
_FALLBACKS = re.compile(r"(?:\bor\b|\|\||\?\?|\bdefault[ \t]*=)[ \t]*")
_CALL_ARG = re.compile(r"[ \t]*,[ \t]*(?:default[ \t]*=[ \t]*)?")
_TOKEN_SHAPE = re.compile(
    r"gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|[sr]k_(?:live|test)_[A-Za-z0-9]{8,}"
    r"|sk-(?=[A-Za-z0-9_-]{0,200}\d)[A-Za-z0-9_-]{20,}|A[KS]IA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}|eyJ[\w-]{10,}\.[\w-]{10,}\.[\w-]*")
_URL_PW = re.compile(r"(?<![a-z0-9+.-])[a-z][a-z0-9+.-]*://[^\s/:@\"'<>]*:([^\s/@\"'<>]+)@", re.I)
_SHAPE = re.compile(_TOKEN_SHAPE.pattern + r"|(?<![a-z0-9+.-])[a-z][a-z0-9+.-]*://[^\s/:@\"']+:[^\s/@\"']+@")
# an auth scheme then its credential; = is base64 padding here, not a separator
_AUTH = re.compile(r"\b(?:Basic|Bearer|Token|Digest)[ \t]+([A-Za-z0-9._~+/=-]{6,})", re.I)
_SCHEME = re.compile(r"Bearer|Basic|Token|Digest", re.I)
_PEM_BEGIN = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
_PEM_LINE = re.compile(r"[A-Za-z0-9+/=]*|[A-Za-z][A-Za-z0-9-]*:(?:\s.*)?")
_PEM_BODY = re.compile(r"[A-Za-z0-9+/=]+")
_PEM_END = re.compile(r"-----END [A-Z ]*PRIVATE KEY-----")
# a PEM written on one line with \n escapes (JSON): its body up to the END marker, else up to the closing quote
_PEM_INLINE = re.compile(r'(-----BEGIN [A-Z ]*PRIVATE KEY-----)\\[rn](?=(?:\\[rn])*[A-Za-z0-9+/=])'
                         r'(?:.*?-----END [A-Z ]*PRIVATE KEY-----|(?:\\.|[^"\\])*)')
_PEM_ESCAPED = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----\\[rn]")
_PEM_IN = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----\\[rn](?=(?:\\[rn])*[A-Za-z0-9+/=])")
_PH = (r"%(?:\([\w.]*\))?[-#0 +]*\d*(?:\.\d+)?[a-zA-Z]|(?<!\$)\{[^{}]*\}|\$\{[\w.]+\}|\$?\{\{[^{}]*\}\}"
       r"|\$[A-Z_][A-Z0-9_]*(?![\w$])")
_PLACEHOLDER = re.compile(r"(?:(?i:Bearer|Basic|Token|Digest)\b)?(?:\s|%s)*" % _PH)
_SQL_PLACEHOLDER = re.compile(r"(?:%s|\?|:[A-Za-z_]\w*|\$\d+|@[A-Za-z_]\w*)+" % _PH)
# evidence a reader needs and no secret: enums, references, paths, versions, dotted identifiers
_ENUMS = {"true", "false", "yes", "no", "on", "off", "enabled", "disabled", "none", "null", "nil", "inherit",
          "read", "write", "required", "optional"}
_REFERENCE = re.compile(r"\$(?:[A-Z_][A-Z0-9_]*|[a-z_][a-z0-9_]*)|\$\{[A-Za-z_]\w*(?::?[-=?+])?\}|\$\(.*\)"
                        r"|\$?\{\{[^{}]*\}\}", re.S)
_DEFAULTED = re.compile(r"\$\{[A-Za-z_]\w*:?[-=?+](?P<d>[^{}]+)\}")
_EVIDENCE = re.compile(r"(?:\./|\.\./|~/|[A-Za-z]:[\\/])\S*|/[^/\s]+(?:/[^/\s]*)+"
                       r"|(?:[\^~]|[<>]=?|=)?\d+(?:\.\d+)+(?:-(?:alpha|beta|rc|pre|dev|preview)(?:\.?\d+)*)?"
                       r"|(?:[\^~]|[<>]=?)\d+|[A-Za-z_]+(?:\.[A-Za-z_]+){2,}|(?:[A-Za-z_]\w*\.)+[A-Z][A-Za-z]*[a-z][A-Za-z]*")
_BLOCK = re.compile(r"[|>][-+]?\d*")
_MAPPING = re.compile(r"\s*(?:-\s+)?(?:\"[^\"]*\"|'[^']*'|[^\s#'\"-][^#]*?)\s*:(?:\s|$)")
_SHELL = re.compile(r"(?:^|[;&|]\s*|\bexport\s+)\s*([\w.$-]+)=(?=\S)")
_MAKE = re.compile(r"\s*(?:export\s+|override\s+)?([\w.$-]+)\s*[:?+!]?=[ \t]*")
_DEFINE = re.compile(r"#\s*define\s+([\w.$-]+)[ \t]+")
_LEGACY_ENV = re.compile(r"\s*ENV\s+([\w.$-]+)\s+(\S+)\s*$", re.I)
_PAIR = re.compile(r"\b(?:name|key)[\"']?\s*[:=]\s*([\"']?)([\w.$-]+)\1[^{}<>\n]{0,200}?\bvalue[\"']?\s*[:=]\s*", re.I)
_PAIR_NAME = re.compile(r"\s*(?:-\s+)?name:\s*([\"']?)([\w.$-]+)\1\s*$")
_PAIR_VALUE = re.compile(r"\s*value:[ \t]*")
_XML = re.compile(r"<(?P<tag>[\w.$-]+)(?:\s[^<>]*)?>(?P<v>[^<]+)</(?P=tag)>")
_FLAG_SEP = re.compile(r"=|[ \t]+")
_FLAG_USER = re.compile(r"(?<![\w-])(?:-u|--user)[ \t]+[\"']?[^\s:\"']+:(?=\S)")
_NETRC = re.compile(r"(?<!\S)password\s+(?=[^\s=:])")
_HTPASSWD = re.compile(r"\s*[^\s:#][^:]*:(?=\S)")
_PGPASS = re.compile(r"(?:(?:\\.|[^:\\\n])*:){4}(?=\S)")
_PREFIXES = {"b", "r", "u", "f", "rb", "br", "fr", "rf"}
_SUFFIXES = (".example", ".sample", ".dist", ".tmpl", ".template", ".j2", ".bak", ".orig")
_CONFIG_EXT = {".ini", ".cfg", ".conf", ".cnf", ".properties", ".yaml", ".yml", ".toml", ".json", ".env",
               ".service", ".socket"}
_CONFIG_NAMES = {".npmrc", ".pypirc", ".s3cfg", ".gitconfig", ".boto"}
_DOC_EXT = {".md", ".rst", ".txt", ".adoc"}
_SHELL_EXT = {".sh", ".bash", ".zsh", ".ksh"}
_SHELL_NAMES = {".bashrc", ".bash_profile", ".bash_login", ".profile", ".zshrc", ".zprofile", ".zshenv", ".kshrc"}
_CONFIG_KINDS = {"config", "inventory", "netrc", "htpasswd", "pgpass"}
_CLOSERS = {}
_QUOTE = re.compile(r"[\"'`\\]")


@functools.lru_cache(maxsize=8192)
def _sensitive(name):
    """True when a key or identifier names a credential: its last word (split on _ - . $ and camelCase, a trailing
    number dropped) is a credential noun, or ends in one, or is `key` after a credential word."""
    words = [w.lower() for part in re.split(r"[^A-Za-z0-9]+", name) for w in _WORDS.findall(part)]
    while words and words[-1].isdigit():
        words.pop()
    if not words:
        return False
    last = words[-1].rstrip("0123456789")
    if last in _NOUNS or last.endswith(("password", "passwd", "passphrase", "secret", "token")):
        return True
    return last == "key" and len(words) > 1 and words[-2] in _KEY_PREFIXES or last[:-3] in _KEY_PREFIXES \
        and last.endswith("key")


def _kind(path, text=None):
    """The rules a file's lines take, from its path (and first line when it has no extension; None: code)."""
    if not isinstance(path, str) or not path:
        return "code"
    parts = path.replace("\\", "/").lower().split("/")
    name = next((parts[-1][:-len(s)] for s in _SUFFIXES if parts[-1].endswith(s) and parts[-1] != s), parts[-1])
    ext = os.path.splitext(name)[1]
    if name.strip("._") in ("netrc", "htpasswd", "pgpass"):
        return name.strip("._")
    if ext in _SHELL_EXT or name in _SHELL_NAMES:
        return "shell"
    if name in ("makefile", "gnumakefile") or ext == ".mk":
        return "make"
    if name.startswith("dockerfile") or ext == ".dockerfile":
        return "dockerfile"
    if (name == "hosts" or "inventory" in parts[:-1]) and ext not in (".yml", ".yaml", ".json"):
        return "inventory"  # INI inventory: one name=value pair after another
    if (name.startswith((".env", "docker-compose")) or ext in _CONFIG_EXT or name in _CONFIG_NAMES
            or {"group_vars", "host_vars", "inventory"} & set(parts[:-1])):
        return "config"
    if ext in _DOC_EXT:
        return "prose"
    if ext:
        return "code"
    first = (text or "").split("\n", 1)[0]
    if first.startswith("#!"):
        return "shell" if re.search(r"\b(?:ba|z|k|da)?sh\b", first) else "code"
    return "config"


def _close(line, i, quote, escapes=True, end=None):
    """Index of the closing quote of a literal whose contents start at i, before end, or -1."""
    rx = _CLOSERS.get((quote, escapes))
    if rx is None:
        q = re.escape(quote)
        body = r'(?:""|[^"])*' if not escapes else r"(?:\\.|(?!%s)[^\\])*" % q
        rx = _CLOSERS[(quote, escapes)] = re.compile(body + q, re.S)  # C# verbatim doubles its quotes
    m = rx.match(line, i, len(line) if end is None else end)
    return m.end() - len(quote) if m else -1


def _escaped_quotes(line, a, b):
    """Positions of the \\" escapes in line[a:b], in order; in \\\\" the quote is not escaped."""
    i = line.find("\\", a, b)
    while 0 <= i < b - 1:
        if line[i + 1] == '"':
            yield i
        i = line.find("\\", i + 2, b)


def literal_spans(line):
    """(start, contents start, contents end, end, nested) of each quoted literal in one line: '…', "…", '''…''',
    \"\"\"…\"\"\", `…` with an optional b/r/u/f/rb/br/fr prefix, C#'s @"…", and \\"…\\" (escaped JSON, also nested
    inside another literal). A triple-quoted or backtick literal left open runs to the end of the line."""
    out, i, n, unclosed = [], 0, len(line), set()
    while i < n:
        q = _QUOTE.search(line, i)  # jump to the next quote or backslash
        if q is None:
            break
        i = q.start()
        c = line[i]
        if c == "\\":
            close = next(_escaped_quotes(line, i + 2, n), -1) if line.startswith('\\"', i) else -1
            if close >= 0:
                out.append((i, i + 2, close, close + 2, False))
            i = close + 2 if close >= 0 else i + 2
            continue
        if c not in "\"'`" or c in unclosed:
            i += 1
            continue
        k = i
        while k > 0 and i - k < 3 and line[k - 1].isalpha():
            k -= 1
        word = line[k:i]
        if (word and word.lower() not in _PREFIXES) or (k > 0 and (line[k - 1].isalnum() or line[k - 1] == "_")):
            i += 1
            continue
        if c == '"' and i > 0 and line[i - 1] == "@":
            close = _close(line, i + 1, '"', escapes=False)
            if close >= 0:
                out.append((i - 1, i + 1, close, close + 1, False))
            i = close + 1 if close >= 0 else i + 1
            continue
        quote = c * 3 if c != "`" and line.startswith(c * 3, i) else c
        close = _close(line, i + len(quote), quote)
        if close < 0 and len(quote) == 1 and c != "`":
            unclosed.add(c)  # no later quote of this kind closes either
            i += 1
            continue
        start, cs = k, i + len(quote)
        ce, end = (n, n) if close < 0 else (close, close + len(quote))
        out.append((start, cs, ce, end, False))
        quotes = list(_escaped_quotes(line, cs, ce))
        out += [(a, a + 2, b, b + 2, True) for a, b in zip(quotes[::2], quotes[1::2])]
        i = end
    return out


class _Line:
    """One line with its literals, whitespace-free runs and brackets indexed by position, built once."""

    def __init__(self, text):
        self.text, n = text, len(text)
        self.spans = literal_spans(text)
        self.tops = [sp for sp in self.spans if not sp[4]]
        self.at = {sp[0]: sp for sp in self.spans}
        self.ends = {sp[3] for sp in self.tops}
        self.owner = [None] * n  # innermost literal whose contents hold each position
        for sp in self.spans:
            self.owner[sp[1]:sp[2]] = [sp] * (sp[2] - sp[1])
        self.ws = [m.span() for m in re.finditer(r"\S+", text)]  # whitespace-free runs
        self.starts = [a for a, _ in self.ws]
        self.run = [None] * n  # the run outside literals holding each position, cut at literal edges
        bounds = sorted((sp[0], sp[3]) for sp in self.tops)
        b = 0
        for a, e in self.ws:
            pos = a
            while b < len(bounds) and bounds[b][1] <= pos:
                b += 1
            k = b
            while k < len(bounds) and bounds[k][0] < e:
                if bounds[k][0] > pos:
                    self.run[pos:bounds[k][0]] = [(pos, bounds[k][0])] * (bounds[k][0] - pos)
                pos = max(pos, bounds[k][1])
                k += 1
            if pos < e:
                self.run[pos:e] = [(pos, e)] * (e - pos)
        self._closes = None
        # a name in ${NAME:-x} is a reference, not a key
        self.names = [m for m in _IDENT.finditer(text) if _sensitive(m.group())
                      and text[max(0, m.start() - 2):m.start()] != "${"]
        self.name_starts = [m.start() for m in self.names]
        cut = next((m.start() for m in re.finditer(r"\s[#;]", text) if self.owner[m.start()] is None), n)
        self.comment = cut

    def inner(self, pos):
        return self.owner[pos] if 0 <= pos < len(self.text) else None

    def runs(self):
        return sorted(set(r for r in self.run if r is not None))

    def run_end(self, s):
        r = self.run[s] if 0 <= s < len(self.text) else None
        return r[1] if r else s

    def token_end(self, s):
        """End of the whitespace-free token at s: inside a literal it stops at the literal's end or a \\"."""
        sp = self.inner(s)
        if sp is None:
            return self.run_end(s)
        e = s
        while e < sp[2] and not self.text[e].isspace() and not self.text.startswith('\\"', e):
            e += 2 if self.text[e] == "\\" else 1
        return min(e, sp[2])

    def close_of(self, i):
        """Index just past the bracket closing the one at i, or the line's end."""
        if self._closes is None:
            self._closes, stack, j, t = {}, [], 0, self.text
            while j < len(t):
                if j in self.at and not self.at[j][4]:
                    j = self.at[j][3]
                    continue
                if t[j] in "([{":
                    stack.append(j)
                elif t[j] in ")]}" and stack:
                    self._closes[stack.pop()] = j + 1
                j += 1
        return self._closes.get(i, len(self.text))


def _placeholder(text, sql=False):
    """True for a format or template placeholder (%s, {name}, ${NAME}, {{ x }}; ?, :name, $1 in SQL)."""
    return bool(_PLACEHOLDER.fullmatch(text) or sql and _SQL_PLACEHOLDER.fullmatch(text))


def _evidence(value):
    """True for a value that is no secret and that a reader needs: an enum, a reference ($VAR, ${VAR}, $(cmd),
    {{ x }}), a path, a version or a dotted identifier."""
    return value.lower() in _ENUMS or bool(_REFERENCE.fullmatch(value) or _EVIDENCE.fullmatch(value))


def _names(ln, a=0, b=None):
    """Sensitive names in the line's text[a:b], found once per line."""
    b = len(ln.text) if b is None else b
    lo, hi = bisect.bisect_left(ln.name_starts, a), bisect.bisect_left(ln.name_starts, b)
    return [m for m in ln.names[lo:hi] if m.end() <= b]


def _keys(ln, op_re):
    """(name match, op match, key literal or None) for each sensitive name outside a literal or forming a whole
    quoted key."""
    for m in _names(ln):
        sp = ln.inner(m.start())
        if sp is not None and (m.start(), m.end()) != (sp[1], sp[2]):
            continue
        op = op_re.match(ln.text, sp[3] if sp is not None else m.end())
        if op:
            yield m, op, sp


def _edits(ln, kind, after_call=False):
    """(start, end) spans of the line to replace with the mark; after_call: the line before ended in `name(`."""
    if kind == "strict":
        return _edits(ln, "config") + _edits(ln, "prose") + _edits(ln, "netrc")
    t, n, edits = ln.text, len(ln.text), []

    def value(s, e, sql=False, check=True):
        body = t[s:e]
        if not body or body == MARK:
            return
        if check:
            d = _DEFAULTED.fullmatch(body)
            if d:  # ${NAME:-default}: the reference stays, a literal default goes
                if d.group("d") != MARK and not _evidence(d.group("d")):
                    edits.append((s + d.start("d"), s + d.end("d")))
                return
            if _placeholder(body, sql) or _evidence(body):
                return
        edits.append((s, e))

    def lit(sp, sql=False, check=True):
        value(sp[1], sp[2], sql, check)

    def tok(s, e, check=True):
        while check and e > s and t[e - 1] in ",;)]}":  # a trailing separator or unmatched closer is no value
            opener = {")": "(", "]": "[", "}": "{"}.get(t[e - 1])
            if opener and t[s:e].count(opener) >= t[s:e].count(t[e - 1]):
                break
            e -= 1
        value(s, e, check=check)

    def value_at(v, single=True):
        """Mask the value at v: a literal's contents; else its first word (single) or every word up to a comment.
        After an auth scheme the credential follows. Returns where the value ends."""
        if v >= n or t[v].isspace():
            return v
        if v in ln.at:
            lit(ln.at[v])
            return ln.at[v][3]
        if ln.inner(v) is not None:
            e = ln.token_end(v)
            tok(v, e)
            return e
        k = bisect.bisect_right(ln.starts, v) - 1
        first = t[v:ln.ws[k][1]]
        if single or ln.ws[k][1] >= ln.comment:
            if first not in ("(", "[", "{") and not _BLOCK.fullmatch(first) and not _SCHEME.fullmatch(first):
                tok(v, ln.ws[k][1])
            return ln.ws[k][1]
        words = [(v, ln.ws[k][1])] + ln.ws[k + 1:bisect.bisect_left(ln.starts, ln.comment)]
        whole = t[v:words[-1][1]]
        if not (_evidence(whole) or _placeholder(whole) or _DEFAULTED.fullmatch(whole)):
            for w in words[1:] if _SCHEME.fullmatch(first) else words:
                tok(*w, check=False)
        elif _DEFAULTED.fullmatch(whole):
            tok(v, words[-1][1])
        return ln.comment

    # rule 4: a credential shape; a literal holding one loses its whole contents
    for m in list(_TOKEN_SHAPE.finditer(t)) + list(_PEM_IN.finditer(t)):
        sp = ln.inner(m.start())
        if sp is not None:
            edits.append((sp[1], sp[2]))
            continue
        a, b = ln.run[m.start()] or (m.start(), m.end())
        # the token starts after the run's first `=` or `:` before the shape, so `KEY=` stays
        cuts = [x for x in (t.find("=", a, m.start()), t.find(":", a, m.start())) if x >= 0]
        tok(min(cuts) + 1 if cuts else a, b, check=False)
    for m in _URL_PW.finditer(t):
        tok(*m.span(1))
    for m in _AUTH.finditer(t):  # Basic, Bearer, Token, Digest: the credential after the scheme word
        if re.search(r"[\d=+/]|[a-z][A-Z]", m.group(1)):  # base64 or a token, not an English word
            tok(*m.span(1), check=False)
    # rule 3: NAME=token or NAME: token inside a literal
    for m in ln.names:
        sp = ln.inner(m.start())
        op = _INNER_OP.match(t, m.end(), sp[2]) if sp is not None and m.end() <= sp[2] else None
        if not op:
            continue
        p = op.end()
        if p in ln.at and ln.at[p][4]:
            lit(ln.at[p], sql=True)
            continue
        if p < sp[2] and t[p] in "\"'":  # the other quote kind: a literal of its own
            close = _close(t, p + 1, t[p], end=sp[2])
            if close > p + 1:
                lit((p, p + 1, close, close + 1), sql=True)
            continue
        e = ln.token_end(p)
        word = t[p:e]
        if word and not _SCHEME.fullmatch(word) and not _placeholder(word.split("&")[0], sql=True) \
                and word.strip("\"'`(){}[],;+") not in ("", MARK):
            tok(p, e)
    # name/value pairs, XML elements, #define, command-line flags: every file type
    for m in _PAIR.finditer(t) if "value" in t.lower() else ():
        if _sensitive(m.group(2)):
            value_at(m.end())
    for m in _XML.finditer(t) if "</" in t else ():
        v = m.group("v").strip()
        if _sensitive(m.group("tag")) and v and v != MARK and not _evidence(v):
            edits.append(m.span("v"))
    for m in _DEFINE.finditer(t) if "define" in t else ():
        if _sensitive(m.group(1)) and m.end() in ln.at:
            lit(ln.at[m.end()])
    for m in _names(ln):  # --password=x, --token x
        sep = _FLAG_SEP.match(t, m.end()) if m.group().startswith("-") else None
        if sep and sep.end() < n and t[sep.end()] != "-":
            value_at(sep.end())
    for m in _FLAG_USER.finditer(t):
        tok(m.end(), ln.token_end(m.end()))
    line_kind = kind
    if kind == "dockerfile":
        line_kind = "config" if re.match(r"\s*(?:ENV|ARG)\s", t, re.I) else "code"
        legacy = _LEGACY_ENV.match(t)
        if legacy and _sensitive(legacy.group(1)):
            tok(*legacy.span(2))
    # rules 1 and 2: a sensitive key or name and its value
    if line_kind in _CONFIG_KINDS:
        # a value runs to the line's end, except in name=value pair lines (ENV, Environment=, INI inventories)
        pairs = kind in ("dockerfile", "inventory") or t.lstrip().startswith("Environment=")
        covered = -1
        for m, op, key in _keys(ln, _OP_PLAIN):
            if m.start() >= covered and op.group("op") in ("=", ":", ":="):
                covered = value_at(op.end(), single=pairs)
    else:
        fallbacks = [m.end() for m in _FALLBACKS.finditer(t) if m.end() in ln.at]
        stops = [i for i, c in enumerate(t) if c == ";" and ln.owner[i] is None] if ";" in t else []
        for m, op, key in _keys(ln, _OP_CODE):
            v, o = op.end(), op.group("op")
            if v in ln.at:
                lit(ln.at[v])
            elif o in ("=", ":", ":=") and v < n and t[v] in "([":
                close = ln.close_of(v)
                for sp in ln.tops:
                    if v < sp[0] and sp[3] <= close:
                        lit(sp)
            if o in ("=", ":", ":=") and v not in ln.at:  # NAME = lookup or "default"
                f = bisect.bisect_left(fallbacks, v)
                stop = bisect.bisect_left(stops, v)
                if f < len(fallbacks) and (stop == len(stops) or fallbacks[f] < stops[stop]):
                    lit(ln.at[fallbacks[f]])
        for m in _names(ln):
            sp = ln.inner(m.start())
            if sp is None or (m.start(), m.end()) == (sp[1], sp[2]):
                end = sp[3] if sp is not None else m.end()
                fb = _FALLBACK.match(t, end)  # os.environ.get("API_KEY") or "default"
                if fb and fb.end() in ln.at:
                    lit(ln.at[fb.end()])
                arg = _CALL_ARG.match(t, end) if sp is not None else None  # getenv("API_KEY", "default")
                if arg and arg.end() in ln.at and (re.search(r"\w\(\s*$", t[max(0, sp[0] - 80):sp[0]])
                                                   or after_call and not t[:sp[0]].strip()):
                    lit(ln.at[arg.end()])
        if line_kind == "prose":
            for m, op, key in _keys(ln, _OP_PROSE):
                v = op.end()
                k = bisect.bisect_right(ln.starts, v) - 1
                if k >= 0 and v < ln.ws[k][1] and re.fullmatch(r"[*_~|]+", t[v:ln.ws[k][1]]):
                    v = ln.starts[k + 1] if k + 1 < len(ln.starts) else n  # emphasis before the value
                value_at(v)
            if t.lstrip().startswith("|"):  # a table row: | NAME | value |
                bars = [i for i, c in enumerate(t) if c == "|" and ln.owner[i] is None]
                for (a1, b1), (a2, b2) in zip(zip(bars, bars[1:]), zip(bars[1:], bars[2:])):
                    name = t[a1 + 1:b1].strip().strip("*_`~ ")
                    if name and _IDENT.fullmatch(name) and _sensitive(name):
                        for w in re.finditer(r"[^\s|]+", t[a2 + 1:b2]):
                            s, e = a2 + 1 + w.start(), a2 + 1 + w.end()
                            lit(ln.at[s]) if s in ln.at else tok(s, e)
    if line_kind in ("shell", "make"):
        for m in _SHELL.finditer(t):
            if _sensitive(m.group(1)) and ln.inner(m.start(1)) is None and m.end() not in ln.at \
                    and not t.startswith("$(", m.end()):  # a command substitution is a reference
                tok(m.end(), ln.run_end(m.end()))
    if line_kind == "make":
        m = _MAKE.match(t)
        if m and _sensitive(m.group(1)):
            value_at(m.end(), single=False)
    if line_kind == "netrc":
        for m in _NETRC.finditer(t):
            tok(m.end(), ln.run_end(m.end()), check=False)
    if line_kind in ("htpasswd", "pgpass"):
        m = (_HTPASSWD if line_kind == "htpasswd" else _PGPASS).match(t)
        if m and t[m.end():].strip() != MARK:
            k = bisect.bisect_right(ln.starts, m.end()) - 1
            edits.extend(w for w in [(m.end(), ln.ws[k][1])] + ln.ws[k + 1:] if t[w[0]:w[1]] != MARK)
    return edits


def _apply(line, edits):
    """line with each edit replaced by the mark (overlapping edits merged), and the count."""
    kept = []
    for s, e in sorted(set(edits), key=lambda x: (x[0], -x[1])):
        if kept and s < kept[-1][1]:
            kept[-1] = (kept[-1][0], max(kept[-1][1], e))
            continue
        kept.append((s, e))
    out, pos = [], 0
    for s, e in kept:
        out += [line[pos:s], MARK]
        pos = e
    return "".join(out) + line[pos:], len(kept)


def _indent(line):
    return len(line) - len(line.lstrip())


def _literal_only(line):
    """True when line holds only quoted literals joined by commas or +, and maybe a trailing comment."""
    tops = [sp for sp in literal_spans(line) if not sp[4]]
    gaps = [line[a[3]:b[0]] for a, b in zip([(0, 0, 0, 0)] + tops, tops + [(len(line),) * 4])]
    rest = re.sub(r"\s*(?:#|//).*$", "", "".join(gaps))
    return bool(tops) and not rest.strip(" \t,+")


def value_lines(lines, i, kind, ln=None):
    """(how, 0-based indices) of the lines after line i holding the multi-line value it opens under a sensitive
    name, or None: a YAML block scalar, a YAML plain scalar or sequence (config files), the string-literal lines
    of a `(` or `[`, the lines of a triple-quoted or backtick string, or the `value:` line after `- name: NAME`.
    A mapping is no value."""
    ln = ln or _Line(lines[i].rstrip("\r\n"))
    line, after = ln.text, range(i + 1, len(lines))
    pair = _PAIR_NAME.match(line)
    if pair and _sensitive(pair.group(2)):
        j = next((j for j in after if lines[j].strip()), None)
        return (("pair", None), [j]) if j is not None and _PAIR_VALUE.match(lines[j]) else None
    last = None
    for last in _keys(ln, _OP_PLAIN):
        pass
    if last is None:
        return None
    op = last[1]
    v = op.end()
    rest = line[v:ln.comment].strip()
    opened = ln.at.get(v)
    if opened is not None and opened[2] == opened[3] == len(line):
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
    if not rest and op.group("op") == ":" and kind in ("config", "strict"):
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


def _value_edits(ln, how):
    """Edits that mask a multi-line value's line: its literals' contents and its other runs."""
    t = ln.text
    if how[0] == "pair":
        v = _PAIR_VALUE.match(t).end()
        if v in ln.at:
            sp = ln.at[v]
            return [(sp[1], sp[2])] if sp[2] > sp[1] and t[sp[1]:sp[2]] != MARK and not _evidence(t[sp[1]:sp[2]]) \
                else []
        words = [w for w in ln.ws if w[0] >= v]
        first = t[words[0][0]:words[0][1]] if words else ""
        if not words or first == MARK or len(words) == 1 and _evidence(first) or first.startswith("$"):
            return []
        return words
    if how[0] == "strings":
        return [(sp[1], sp[2]) for sp in ln.tops if sp[2] > sp[1] and t[sp[1]:sp[2]] != MARK]
    limit = t.find(how[1]) if how[0] == "triple" and how[1] in t else len(t)
    edits = [(sp[1], sp[2]) for sp in ln.tops if sp[0] < limit and sp[2] > sp[1] and t[sp[1]:sp[2]] != MARK]
    runs = [r for r in ln.runs() if r[0] < limit and t[r[0]:r[1]] != MARK]
    if how[0] == "seq" and runs and t[runs[0][0]:runs[0][1]] == "-":
        runs = runs[1:]
    return edits + runs


def _pem_inline(line):
    """line with each \\n-escaped PEM that no closed literal holds cut to its opening marker, and the count."""
    if "-----BEGIN" not in line:
        return line, 0
    spans = literal_spans(line)
    hits = [m for m in _PEM_INLINE.finditer(line) if not any(sp[1] <= m.start() < sp[2] < sp[3] for sp in spans)]
    for m in reversed(hits):
        line = line[:m.start()] + m.group(1) + line[m.end():]
    return line, len(hits)


def _mask_lines(lines, kind):
    """(masked lines, a PEM body line None, aligned with lines; number of masks) for lines without line ends."""
    out, count, i, pending, call = [None] * len(lines), 0, 0, {}, False
    while i < len(lines):
        line, inline = _pem_inline(lines[i])
        count += inline
        if _PEM_BEGIN.search(line) and not _PEM_ESCAPED.search(line):
            out[i] = line
            i += 1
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
        ln = _Line(line)
        if i in pending:
            edits = _value_edits(ln, pending[i])
        else:
            edits = _edits(ln, kind, call)
            opened = value_lines(lines, i, kind, ln)
            if opened:
                pending.update((j, opened[0]) for j in opened[1])
        out[i], n = _apply(line, edits)
        count += n
        call = bool(re.search(r"\w\(\s*$", line))  # a call's arguments may start on the next line
        i += 1
    return out, count


def mask_lines(lines, path=None, kind=None):
    """The masked form of each line (no line ends) of one file, None for a PEM body line the mask drops."""
    return _mask_lines(lines, kind or _kind(path, lines[0] if lines else None))[0]


def mask_credentials(text: str, path=None, kind=None) -> tuple[str, int]:
    """Return (masked text, number of masks applied); path picks the file type's rules, or kind names them
    (prose, strict)."""
    lines = text.splitlines(keepends=True)
    bodies = [line.rstrip("\r\n") for line in lines]
    out, count = _mask_lines(bodies, kind or _kind(path, text))
    return "".join(m + line[len(b):] for m, line, b in zip(out, lines, bodies) if m is not None), count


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


def mask_record(value, path=None, kind=None):
    """Mask every string in value, dict keys too: code_snippet (and a code_snippet correction's was/now) by the
    rules of the record's `file` (path when it has none), other strings as prose; kind (strict) overrides both.
    RAW_FIELDS values, and a correction's was/now of one, lose token shapes only. Returns (masked, count)."""
    if isinstance(value, str):
        return mask_credentials(value, kind=kind or "prose")
    if isinstance(value, list):
        pairs = [mask_record(x, path, kind) for x in value]
        return [p[0] for p in pairs], sum(p[1] for p in pairs)
    if isinstance(value, dict):
        path = value["file"] if isinstance(value.get("file"), str) else path
        field = value.get("field")
        root = field.strip("`").split(".")[0] if isinstance(field, str) else None
        raw = RAW_FIELDS | ({"was", "now"} if root in RAW_FIELDS else set())
        code = {"code_snippet"} | ({"was", "now"} if root == "code_snippet" else set())
        out, count = {}, 0
        for k, v in value.items():
            nk, n = mask_credentials(k, kind=kind or "prose") if isinstance(k, str) else (k, 0)
            if isinstance(k, str) and k in raw:
                out[nk], m = _mask_shapes_only(v)
            elif k in code and isinstance(v, str):
                out[nk], m = mask_credentials(v, path, kind)
            else:
                out[nk], m = mask_record(v, path, kind)
            count += n + m
        return out, count
    return value, 0


def looks_unredacted(text: str, path=None, kind=None) -> bool:
    """True when mask_credentials would still change the text."""
    return mask_credentials(text, path, kind)[1] > 0
