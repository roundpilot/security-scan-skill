#!/usr/bin/env python3
"""Mask credential values with [REDACTED] by file type; the snippet check compares snippets with this output."""
from __future__ import annotations

import bisect
import functools
import os
import re

MARK = "[REDACTED]"
# a name is sensitive when one of its words is a credential word and its last word is no qualifier
_CRED_WORDS = {"password", "passwords", "passwd", "pwd", "pass", "passphrase", "secret", "secrets", "token", "tokens",
               "credential", "credentials", "pin", "apikey", "auth", "authorization"}
_CRED_ENDS = ("password", "passwords", "passwd", "passphrase", "secret", "secrets", "token", "tokens", "apikey", "apikeys")
_KEY_QUALIFIERS = {"primary", "sort", "foreign", "cache", "partition", "row", "unique", "composite", "lookup",
                   "idempotency", "map", "dict", "index", "group", "routing", "shard", "public", "publishable", "object",
                   "item", "entry", "column", "table", "bucket", "translation", "locale", "label", "order", "natural",
                   "surrogate", "candidate", "compound", "cursor", "page"}
_QUALIFIERS = {"ttl", "mode", "endpoint", "url", "uri", "path", "file", "dir", "type", "name", "id", "length", "len",
               "min", "max", "size", "count", "timeout", "expiry", "expires", "rounds", "iterations", "port", "version",
               "header", "field", "param", "prefix", "suffix", "format", "policy", "scope", "hint", "enabled",
               "required", "hash", "hasher", "hashers", "algorithm", "method", "provider", "backend", "class", "model",
               "scheme", "realm", "store", "manager", "service", "level", "attempt", "attempts", "retries", "state",
               "status", "user", "bypass", "disabled", "seconds", "minutes", "hours", "days", "ms", "lifetime", "age",
               "strategy", "digits", "history"}
_WORDS = re.compile(r"[A-Z]+(?![a-z])\d*|[A-Z]?[a-z]+\d*|\d+")
_IDENT = re.compile(r"(?<![\w.$-])[\w.$-]+")
# code: an annotation (`name: str =`, `name: &str =`, Go `name string =`) or `[]` may sit between name and `=`
_OP_CODE = re.compile(r"(?:\[\w*\])?\]?(?:\s*:\s*[^=;,(){}\"`\n]{1,60}?(?=\s*=(?![=>]))"
                      r"|[ \t]+[A-Za-z_][\w.\[\]]*(?=[ \t]*=(?![=>])))?"
                      r"[ \t]*(?P<op>:=|===|!==|==|!=|=>|=|:(?!:))[ \t]*")
_OP_PLAIN = re.compile(r"\]?[*_~]*[ \t]*(?P<op>:=|=(?![=>])|:(?!:))[ \t]*")
_PAIR_WORD = re.compile(r"[\w.$-]+=")
_VERBS = {"pass", "pin", "pwd", "auth", "oauth", "authorization", "key", "keys"}  # in prose a word, not a name
_PROSE_NEXT = re.compile(r"[ \t]+(?:(?:is|was|to|as|be|=)[ \t]+)?", re.I)
_PROSE_STOP = frozenset("in on at from to for of and or but which that with by as the a an if when so then it this its into "
                        "via per after before until where while because has have had not is are was were be been can could "
                        "will would should may must does do".split())
_OP_PROSE = re.compile(r"[*_~]*[ \t]*(?P<op>:=|=(?![=>])|:(?!:))[ \t]*")
_INNER_OP = re.compile(r"(?:\\?[\"'])?[ \t]*(?::=|=|:(?!:))[ \t]*")
_FALLBACK = re.compile(r"[\])]*[ \t]*(?:or\b|\|\||\?\?|\?:)[ \t]*")
_FALLBACKS = re.compile(r"(?:\bor\b|\|\||\?\?|\?:|\bdefault[ \t]*=)[ \t]*")
# a call that looks a name up: getenv("NAME", "default"), config("NAME", default="x"), ENV.fetch("NAME", "x")
_LOOKUP = re.compile(r"(?:\b(?:getenv|getEnv|get_env|env|config|fetch|getOrDefault|getProperty)|\benviron\.get"
                     r"|\benviron\.setdefault|\benv\.\w+)\(\s*$")
_CALL_ARG = re.compile(r"[ \t]*,[ \t]*(?:default[ \t]*=[ \t]*)?")
_CALL_END = re.compile(r"([\w$.]+)[ \t]*\([ \t]*$")
# a code line that leaves a sensitive name's value to the next line: `NAME =`, `NAME :=`, `'NAME' =>`, `NAME = \`,
# or only `NAME:`; the next line may start with a lookup call
_NEXT_OPEN = re.compile(r"([\w.$-]+)[\"'`]?\]?[ \t]*(?:(?<![=!<>])(?::=|=>|=)[ \t]*\\?|\\)$")
# or a type annotation between the name and `=`, as in _OP_CODE: `apiToken: string =`, `API_KEY: &str =`
_NEXT_TYPED = re.compile(r"([\w.$-]+)[ \t]*:[ \t]*[^=;,(){}\"`\n]{1,60}?[ \t]*(?<![!<>])=[ \t]*\\?$")
_KEY_COLON = re.compile(r"\s*[\"'`]?([\w$-]+)[\"'`]?[ \t]*:")
_LEAD_CALL = re.compile(r"\s*([\w$.]+)[ \t]*\(")
# a non-call lookup: process.env.NAME, process.env["NAME"], os.environ["NAME"], ENV["NAME"]
_LEAD_ENV = re.compile(r"\s*(?:process\.env(?:\.\w+|\[[\"']\w+[\"']\])|(?:os\.)?environ\[[\"']\w+[\"']\]|ENV\[[\"']\w+[\"']\])")
_ARG_SEP = re.compile(r"[ \t]*,[ \t]*")
_BLANK = re.compile(r"[ \t]*")
# an option call whose flag literal names a credential: add_argument, click.option, typer.Option
_OPTION = re.compile(r"(?:^|\.)(?:add_argument|option)$", re.I)
_TF_VAR = re.compile(r'\s*variable[ \t]+"([\w-]+)"[ \t]*\{')  # Terraform: variable "db_password" {
_TF_DEFAULT = re.compile(r"\bdefault[ \t]*=[ \t]*")
_JOIN = re.compile(r"[ \t]*(?:\+[ \t]*)?")
# a log, print or option call may take a name and then prose: log.info("token", "was refreshed")
_LOGGY = re.compile(r"(?:^|\.)(?:log\w*|\w*print\w*|echo|puts|warn\w*|info|debug|error|fatal|trace|notice|critical"
                    r"|exception|option|add_argument|argument)$", re.I)
_KEYWORDS = {"if", "elif", "while", "for", "return", "and", "or", "not", "in", "switch", "case", "catch", "with"}
_ARG_LINE = re.compile(r"\s*([\"'])([\w.$-]+)\1\s*,")
# root:password@tcp(db:3306)/app, user:pw@proxy:3128, admin:pw@cluster0.mongodb.net/app; not mailto:user@example.com
_DSN = re.compile(r"[\w.%+-]+:([^\s@/:\"'`\\]+)@(?:\w*\(|/|[\w.-]+(?::\d+|/))")
_TOKEN_SHAPE = re.compile(
    r"gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|[sr]k_(?:live|test)_[A-Za-z0-9]{8,}"
    r"|sk-(?=[A-Za-z0-9_-]{0,200}\d)[A-Za-z0-9_-]{20,}|A[KS]IA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}|eyJ[\w-]{10,}\.[\w-]{10,}\.[\w-]*")
_URL_PW = re.compile(r"(?<![a-z0-9+.-])[a-z][a-z0-9+.-]*://[^\s/:@\"'<>]*:([^\s/@\"'<>]+)@", re.I)
_SHAPE = re.compile(_TOKEN_SHAPE.pattern + r"|(?<![a-z0-9+.-])[a-z][a-z0-9+.-]*://[^\s/:@\"']+:[^\s/@\"']+@")
# an auth scheme word, the credential after it (Digest: its response and password)
_SCHEME_WORD = re.compile(r"(Basic|Bearer|Token|Digest)[ \t]+")
_SCHEME_ANY = re.compile(r"(?i:(Basic|Bearer|Token|Digest))[ \t]+")
_SCHEME = re.compile(r"Bearer|Basic|Token|Digest", re.I)
_AUTH_HEADER = re.compile(r"\bAuthorization[\"'`]?[ \t]*[:=][ \t]*[\"'`]?(?=(?i:Basic|Bearer|Token|Digest)[ \t])", re.I)
_AUTH_PARAMS = {"realm", "charset", "error", "scope", "error_description", "error_uri"}
_DIGEST_VALUE = r'[ \t]*=[ \t]*(?:(\\?")((?:[^"\\]|\\[^"]){0,1000})\1|([^\s,"\\]+))'  # "x", \"x\" (escaped JSON), x
_DIGEST = re.compile(r"\b(?:response|password)" + _DIGEST_VALUE, re.I)
_DIGEST_AUTHZ = re.compile(r"\b(?:response|password|username)" + _DIGEST_VALUE, re.I)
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
       r"|\$[A-Z_][A-Z0-9_]*(?![\w$])|#\{[^{}]*\}|<[A-Za-z_][\w -]*>")
_PLACEHOLDER = re.compile(r"(?:(?i:Bearer|Basic|Token|Digest)\b)?(?:\s|%s)*" % _PH)
_ONE_PH = re.compile(_PH)
_SQL_PLACEHOLDER = re.compile(r"(?:%s|\?|:[A-Za-z_]\w*|\$\d+|@[A-Za-z_]\w*)+" % _PH)
# evidence a reader needs and no secret: enums, references, paths, versions, dotted identifiers
_ENUMS = {"true", "false", "yes", "no", "on", "off", "enabled", "disabled", "none", "null", "nil", "inherit",
          "read", "write", "required", "optional"}
_REFERENCE = re.compile(r"\$(?:[A-Z_][A-Z0-9_]*|[a-z_][a-z0-9_]*|\d)|\$\{[A-Za-z_]\w*(?::?[-=?+])?\}"
                        r"|\$?\{\{[^{}'\"]*\}\}")
_DEFAULTED = re.compile(r"\$\{[A-Za-z_]\w*:?[-=?+](?P<d>[^{}]+)\}")
_SPRING = re.compile(r":(?![-=?+:])")  # ${jwt.secret:default}, not ${NAME:-default}
_TEMPLATE = re.compile(r"\$?\{\{(?:[^{}]|\{(?!\{)|\}(?!\}))*\}\}")  # one {{ }} block, no {{ inside: linear
_INNER_LITERAL = re.compile(r"(['\"])((?:\\.|(?!\1).)*)\1")
_TEMPLATE_ARGS = {"lookup", "query", "q", "env", "password_hash", "hash"}  # their arguments name a source or a method
_EVIDENCE = re.compile(r"(?:\./|\.\./|~/|[A-Za-z]:[\\/])\S*|/[^/\s]+(?:/[^/\s]*)+"
                       r"|(?:[\^~]|[<>]=?|=)?\d+(?:\.\d+){2,}(?:-(?:alpha|beta|rc|pre|dev|preview)(?:\.?\d+)*)?"
                       r"|\d+\.\d+-(?:alpha|beta|rc|pre|dev|preview)(?:\.?\d+)*"
                       r"|(?:[\^~]|[<>]=?)\d+(?:\.\d+)*|[A-Za-z_]+(?:\.[A-Za-z_]+){2,}"
                       r"|(?:[A-Za-z_]\w*\.)+[A-Z](?=[A-Za-z]*[a-z])[A-Za-z]*")
_TYPE_WORDS = {"string", "str", "int", "integer", "bool", "boolean", "number", "float", "list", "array", "object",
               "dict", "map", "any"}
_BLOCK = re.compile(r"[|>][-+]?\d*")
_MAPPING = re.compile(r"\s*(?:-\s+)?(?:\"[^\"]*\"|'[^']*'|[^\s#'\"-][^#]*?)\s*:(?:\s|$)")
_SHELL = re.compile(r"(?:^|[;&|]\s*|\bexport\s+)\s*([\w.$-]+)=(?=\S)")
_MAKE = re.compile(r"\s*(?:export\s+|override\s+)?([\w.$-]+)\s*[:?+!]?=[ \t]*")
_DEFINE = re.compile(r"#\s*define\s+([\w.$-]+)[ \t]+")
_LEGACY_ENV = re.compile(r"\s*ENV\s+([\w.$-]+)\s+(?=[^\s=])", re.I)
_PAIR = re.compile(r"\b(?:name|key)[\"']?\s*[:=]\s*([\"']?)([\w.$-]+)\1[^{}<>\n]{0,200}?\bvalue[\"']?\s*[:=]\s*", re.I)
_PAIR_NAME = re.compile(r"\s*(?:-\s+)?name:\s*([\"']?)([\w.$-]+)\1\s*$")
_PAIR_VALUE = re.compile(r"\s*value:[ \t]*")
_XML = re.compile(r"<(?P<tag>[\w.$-]+)(?:\s[^<>]*)?>(?P<v>[^<]+)</(?P=tag)>")
_FLAG_SEP = re.compile(r"=|[ \t]+")
_SQL_PW = re.compile(r"\b(?:PASSWORD[ \t]+FOR[ \t]+[^=;\s]+[ \t]*=[ \t]*|PASSWORD[ \t]+|IDENTIFIED[ \t]+BY[ \t]+)", re.I)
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
_C_FAMILY = {".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".java", ".c", ".h", ".cc", ".cpp", ".hpp", ".cs", ".go",
             ".rs", ".kt", ".swift", ".scala", ".php"}
_HASH_FAMILY = {".yaml", ".yml", ".toml", ".env", ".sh", ".bash", ".zsh", ".ksh", ".py", ".rb"}
_FILE_EXT = {e.strip(".") for e in _CONFIG_EXT | _DOC_EXT | _SHELL_EXT | _C_FAMILY | _HASH_FAMILY | set(_SUFFIXES)} | {
    "mk", "dockerfile", "xml", "html", "htm", "pem", "crt", "cer", "csv", "log", "sql", "tf"}
_DOCKER_ENV = re.compile(r"\s*(?:ENV|ARG)\s", re.I)
_CLOSERS = {}
_QUOTE = re.compile(r"[\"'`\\]")
_NUMBER = re.compile(r"-?\d+(?:\.\d+)?(?![\w.])")


@functools.lru_cache(maxsize=8192)
def _sensitive(name, code=False):
    """True when a key or identifier names a credential: one of its words (split on _ - . $ and camelCase, a trailing
    number dropped) is or ends in a credential word, or is `key(s)` after a prefix that is no key qualifier (in code a
    bare lowercase `key`, `e.key` or `KEY_UP` names none; a whole `KEY` or `KEYS` does), and its last word is no
    qualifier (token_ttl, auth_backend)."""
    raw, first, whole = [], set(), set()
    for seg in re.split(r"[^A-Za-z0-9_-]+", name):
        first.add(len(raw))
        whole.update([len(raw)] if seg in ("KEY", "KEYS") else [])
        raw += [x for x in _WORDS.findall(seg) if x.lower().rstrip("0123456789")]
    words = [x.lower().rstrip("0123456789") for x in raw]
    ext = name.rsplit(".", 1)[1].lower() if "." in name else ""
    if not words or words[-1] in _QUALIFIERS or ext in _FILE_EXT or ext.rstrip("0123456789") in _FILE_EXT:
        return False  # auth.py, secrets.j2, secrets.yml2 name a file
    for i, w in enumerate(words):
        if w in _CRED_WORDS or w.endswith(_CRED_ENDS):
            return True
        if w in ("key", "keys"):
            if (i not in first or not code or i in whole) and (i == 0 or words[i - 1] not in _KEY_QUALIFIERS):
                return True
        elif w.endswith(("key", "keys")) and w[:-4 if w.endswith("s") else -3] not in _KEY_QUALIFIERS:
            return True  # secretkey, SIGNINGKEY, APIKEYS
    return False


def _code(kind, line):
    """True when a line takes code rules for names (a bare `key` names no credential): any but a config line."""
    return not (kind in _CONFIG_KINDS or kind == "strict" or kind == "dockerfile" and _DOCKER_ENV.match(line))


def _authz(name):
    """True when a name is about authorization and ends in auth, authorization or header(s) (Authorization, X-Auth,
    AUTH_HEADER): its value may hold a scheme. auth_password ends in a credential word: its whole value is one."""
    words = [w.lower() for part in re.split(r"[^A-Za-z0-9]+", name) for w in _WORDS.findall(part)]
    return bool(words) and words[-1] in ("auth", "authorization", "header", "headers") and (
        "auth" in words or "authorization" in words)


def _parts(path):
    """(folders, file name less a template or backup suffix, extension) of a path, lower case."""
    parts = path.replace("\\", "/").lower().split("/")
    name = next((parts[-1][:-len(s)] for s in _SUFFIXES if parts[-1].endswith(s) and parts[-1] != s), parts[-1])
    return parts[:-1], name, os.path.splitext(name)[1]


def _kind(path, text=None):
    """The rules a file's lines take, from its path (and first line when it has no extension; None: code)."""
    if not isinstance(path, str) or not path:
        return "code"
    folders, name, ext = _parts(path)
    if name.strip("._") in ("netrc", "htpasswd", "pgpass"):
        return name.strip("._")
    if ext in _SHELL_EXT or name in _SHELL_NAMES:
        return "shell"
    if name in ("makefile", "gnumakefile") or ext == ".mk":
        return "make"
    if name.startswith("dockerfile") or ext == ".dockerfile":
        return "dockerfile"
    if {"group_vars", "host_vars"} & set(folders):
        return "config"
    if (name in ("hosts", "inventory") or "inventory" in folders) and ext in ("", ".ini", ".cfg"):
        return "inventory"  # INI inventory: one name=value pair after another
    if name.startswith((".env", "docker-compose")) or ext in _CONFIG_EXT or name in _CONFIG_NAMES:
        return "config"
    if ext in _DOC_EXT:
        return "prose"
    if ext:
        return "code"
    first = (text or "").split("\n", 1)[0]
    if first.startswith("#!"):
        return "shell" if re.search(r"\b(?:ba|z|k|da)?sh\b", first) else "code"
    return "config"


def _comment(path, kind):
    """The pattern an inline comment starts with in a file of this path and kind, or None."""
    folders, name, ext = _parts(path) if isinstance(path, str) and path else ([], "", "")
    if ext in _C_FAMILY:
        return _C_COMMENT
    if kind == "inventory" or ext in (".ini", ".cfg", ".conf", ".cnf"):
        return _INI_COMMENT
    if ext == ".properties" or kind == "dockerfile":  # a comment starts a line only
        return None
    if (ext in _HASH_FAMILY or name.startswith(".env") or {"group_vars", "host_vars"} & set(folders)
            or kind in ("make", "shell", "netrc", "htpasswd", "pgpass", "strict", "prose")):
        return _HASH_COMMENT
    return _INI_COMMENT if kind == "config" and ext != ".json" else None


_C_COMMENT = re.compile(r"\s(?://|/\*)")
_INI_COMMENT = re.compile(r"\s[;#]")
_HASH_COMMENT = re.compile(r"\s#")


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

    def __init__(self, text, comment=None, code=False):
        self.text, n, self.code = text, len(text), code
        self.spans = literal_spans(text)
        self.tops = [sp for sp in self.spans if not sp[4]]
        self.top_starts = [sp[0] for sp in self.tops]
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
        # a name in ${NAME:-x} is a reference, not a key; in a code literal ${name:x} (Spring) is one whose default goes
        self.names = [m for m in _IDENT.finditer(text) if _sensitive(m.group(), code)
                      and (text[max(0, m.start() - 2):m.start()] != "${"
                           or code and self.owner[m.start()] is not None and _SPRING.match(text, m.end()))]
        self.name_starts = [m.start() for m in self.names]
        self.comment = next((m.start() for m in comment.finditer(text) if self.owner[m.start()] is None), n) \
            if comment is not None else n
        # names about authorization (AUTH_HEADER) whose value may hold an auth scheme
        self.authz = [m for m in _IDENT.finditer(text) if _authz(m.group())] if "uth" in text.lower() else []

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

    def _brackets(self):
        if self._closes is None:
            t, n = self.text, len(self.text)
            self._closes, self._commas, self._open, stack, j = {}, {}, [None] * n, [], 0
            while j < n:
                top = stack[-1] if stack else None
                if j in self.at and not self.at[j][4]:
                    e = self.at[j][3]
                    self._open[j:e] = [top] * (e - j)
                    j = e
                    continue
                self._open[j] = top
                if t[j] in "([{":
                    stack.append(j)
                elif t[j] in ")]}" and stack and t[stack[-1]] == {")": "(", "]": "[", "}": "{"}[t[j]]:
                    self._closes[stack.pop()] = j + 1
                elif t[j] == "," and stack:
                    self._commas.setdefault(stack[-1], []).append(j)
                j += 1

    def close_of(self, i):
        """Index just past the bracket closing the one at i, or the line's end."""
        self._brackets()
        return self._closes.get(i, len(self.text))

    def enclosing(self, i):
        """The innermost bracket open around position i, or None."""
        self._brackets()
        return self._open[i] if 0 <= i < len(self.text) else None

    def value_end(self, pos, default):
        """Where the value of a key at pos ends inside a bracket closed on this line (a one-line JSON or flow
        object): at its next comma or the closer; else default."""
        o = self.enclosing(pos)
        if o is None or o not in self._closes:
            return default
        commas = self._commas.get(o, [])
        k = bisect.bisect_right(commas, pos)
        return min(commas[k] if k < len(commas) else self._closes[o] - 1, default)


def _placeholder(text, sql=False):
    """True for a format or template placeholder (%s, {name}, ${NAME}, {{ x }}; ?, :name, $1 in SQL)."""
    return bool(_PLACEHOLDER.fullmatch(text) or sql and _SQL_PLACEHOLDER.fullmatch(text))


def _template_values(body):
    """(start, end) of each literal's contents in a {{ }} template that holds a value: any but the arguments of
    lookup(), query(), env() or a hash filter ({{ lookup('env', 'X') | default('value') }})."""
    out, calls, i, lits = [], [], 0, {m.start(): m for m in _INNER_LITERAL.finditer(body)}
    while i < len(body):
        m = lits.get(i)
        if m:
            if not (calls and calls[-1] in _TEMPLATE_ARGS):
                out.append(m.span(2))
            i = m.end()
            continue
        if body[i] == "(":
            j = i
            while j > 0 and body[j - 1] in " \t":
                j -= 1
            k = j
            while k > 0 and (body[k - 1].isalnum() or body[k - 1] in "_."):
                k -= 1
            calls.append(body[k:j].rsplit(".", 1)[-1].lower())
        elif body[i] == ")" and calls:
            calls.pop()
        i += 1
    return out


def _template_run(t, v, r):
    """End of the run of {{ }} blocks, references, placeholders and spaces from v, before r: walked once, so it stops
    at the first other word."""
    while v < r:
        m = _TEMPLATE.match(t, v, r) or _REFERENCE.match(t, v, r) or _ONE_PH.match(t, v, r)
        if m and m.end() > v:
            v = m.end()
        elif t[v].isspace():
            v += 1
        else:
            break
    return v


def _template_literals(body):
    """(start, end) of the literals to mask in a value made of {{ }} blocks, with spaces, a scheme word or other
    placeholders between them: every block's values ([] when no block holds a literal); None for any other value."""
    blocks = list(_TEMPLATE.finditer(body)) if "{{" in body else []
    if not blocks or not _PLACEHOLDER.fullmatch(_TEMPLATE.sub(" ", body)):
        return None
    return [(b.start() + x, b.start() + y) for b in blocks for x, y in _template_values(b.group())]


def _evidence(value):
    """True for a value that is no secret and that a reader needs: an enum, a reference ($VAR, ${VAR}, {{ x }},
    $(cmd) of paths and flags), a path, a version or a dotted identifier."""
    if value.lower() in _ENUMS or _REFERENCE.fullmatch(value) or _EVIDENCE.fullmatch(value):
        return True
    if value.startswith("$(") and value.endswith(")") and not re.search(r"[\"'`]", value):
        return all(a.startswith(("-", "$", "/", "./", "../", "~/")) for a in value[2:-1].split()[1:])
    return False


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


def _edits(ln, kind, after_call=None):
    """(start, end) spans of the line to replace with the mark; after_call: the name of the call whose `(` ended the
    line before."""
    if kind == "strict":
        return _edits(ln, "config") + _edits(ln, "prose") + _edits(ln, "netrc")
    t, n, edits = ln.text, len(ln.text), []
    line_kind = kind if kind != "dockerfile" else "config" if _DOCKER_ENV.match(t) else "code"
    # what follows a value's closing quote: in code, markup and prose only an adjacent literal; in a shell or make value
    # every word character up to an operator; in a config value all of it to the value's end
    recipe = line_kind == "make" and t.startswith("\t")  # a make recipe line is shell; an assignment takes the line
    glue = "line" if line_kind in _CONFIG_KINDS or line_kind == "make" and not recipe else \
        "shell" if line_kind in ("shell", "make") else None

    def value(s, e, sql=False, check=True, evidence=True):
        body = t[s:e]
        if not body or body == MARK:
            return
        if check:
            inner = _template_literals(body) if re.search(r"[\"']", body) else None
            if inner is not None:  # {{ a }} {{ pw | default('x') }}: each block's literals, whatever else is there
                edits.extend((s + a, s + b) for a, b in inner if b > a and body[a:b] != MARK)
                return
            d = _DEFAULTED.fullmatch(body)
            if d:  # ${NAME:-default}: the reference stays, a literal default goes
                if d.group("d") != MARK and not _evidence(d.group("d")):
                    edits.append((s + d.start("d"), s + d.end("d")))
                return
            if _placeholder(body, sql) or evidence and _evidence(body):
                return
        edits.append((s, e))

    eqs, digested, defaults = [], {False: (n, n), True: (n, n)}, [0]

    def scheme(s, end, authz=False):
        """Mask the credential after a capitalised auth scheme word at s, before end (Digest: its credential
        parameters); authz: an authorization is written there, so any case, realm= and any token count. False when s
        holds no scheme, "ref" when a reference with no literal follows it (Bearer ${{ secrets.X }})."""
        m = (_SCHEME_ANY if authz else _SCHEME_WORD).match(t, s, end)
        if not m:
            return False
        v = m.end()
        if not eqs:
            eqs.extend([i for i, c in enumerate(t) if c == "="] + [n])
        if m.group(1).lower() == "digest" and eqs[bisect.bisect_left(eqs, v)] < end:
            # each span on its own; a span inside one this pass scanned from an earlier start is scanned already
            a, b = digested[authz]
            for d in (_DIGEST_AUTHZ if authz else _DIGEST).finditer(t, max(v, b) if a <= v else v, end):
                g = 2 if d.group(2) is not None else 3
                value(d.start(g), d.end(g), evidence=False)
            digested[authz] = (a, max(b, end)) if a <= v < b else (v, end)
            return True
        ref = _REFERENCE.match(t, v, end) or _TEMPLATE.match(t, v, end)
        if ref:  # a reference is kept only as the whole rest of the value, a template's literals going; else it goes
            r = end
            while r > v and t[r - 1] in " \t\"',;":
                r -= 1
            if _template_run(t, v, r) == r:  # ${{ secrets.X }}, {{ a }} {{ pw | default('x') }}
                edits.extend((v + a, v + b) for a, b in _template_literals(t[v:r]) or () if t[v + a:v + b] != MARK)
                return "ref"
            e = ref.end()
            while e < end and not t[e].isspace():
                e += 1
            value(v, e, evidence=False)  # ${{ secrets.X }}x, ${TOKEN} x: the reference and what is glued to it
            return True
        e = v
        while e < end and not t[e].isspace():
            e += 1
        if v == e or t[v] in "|=<>?,;)]}&":  # authorization: Token | None is a type, no credential
            return True
        param = re.match(r"(\w+)=(?!=|$)", t[v:e])  # name=value, not base64 padding
        if param:  # Token token=x masks x; realm=, charset=, error=, scope= are no credential outside authz
            if param.group(1).lower() in _AUTH_PARAMS and not authz:
                return True
            v += param.end()
        while v < e and t[v] in "\"'":
            v += 1
        while e > v and t[e - 1] in "\"',;":
            e -= 1
        if _REFERENCE.fullmatch(t[v:e]):
            return "ref"
        value(v, e, evidence=False)
        return True

    def lit(sp, sql=False, check=True, authz=False):
        """Mask a literal under a credential name: its whole contents, or under a name about authorization the
        credential its auth scheme leads."""
        if check and authz and scheme(sp[1], sp[2], authz=True):
            return
        value(sp[1], sp[2], sql, check)

    def inner_lit(p, sp, authz=False):
        """Mask the literal at p inside literal sp, an escaped one or one of the other quote kind; False when none."""
        if p in ln.at and ln.at[p][4]:
            lit(ln.at[p], sql=True, authz=authz)
        elif p < sp[2] and t[p] in "\"'":  # the other quote kind: a literal of its own
            close = _close(t, p + 1, t[p], end=sp[2])
            if close > p + 1:
                lit((p, p + 1, close, close + 1), sql=True, authz=authz)
        else:
            return False
        return True

    def trim(s, e):
        """e less a trailing separator or unmatched closer, which is no value."""
        opens = {c: t.count(o, s, e) for c, o in ((")", "("), ("]", "["), ("}", "{"))}
        shut = {c: t.count(c, s, e) for c in opens}
        while e > s and t[e - 1] in ",;)]}":
            c = t[e - 1]
            if c in opens and opens[c] >= shut[c]:
                break
            shut[c] = shut.get(c, 0) - 1
            e -= 1
        return e

    def tok(s, e, check=True):
        value(s, trim(s, e) if check else e, check=check)

    def shell_end(j, e):
        """Where a shell word from j stops before e: at an operator outside its literals."""
        while j < e and t[j] not in ";&|<>()":
            j = ln.at[j][3] if j in ln.at else j + 1
        return min(j, e)

    def value_at(v, single=True, authz=False, end=None):
        """Mask the value at v, which ends at end (a comment or the line's end by default): a literal's contents and
        what the file kind glues to it; else its first word (single) or every word. Under a name about authorization
        (authz) an auth scheme stays and its credential goes; under any other name the scheme word is part of the
        value. Returns where the value ends."""
        end = ln.comment if end is None else end
        if v >= end or t[v].isspace():
            return v
        stop = bisect.bisect_left(ln.starts, end)
        if v in ln.at:
            sp = ln.at[v]
            lit(sp, authz=authz)
            j = sp[3]
            while j < end and not t[j].isspace():  # "a""b" anywhere; 'a'b, 'a',b in a config or shell value
                if j in ln.at:
                    lit(ln.at[j], authz=authz)
                    e = ln.at[j][3]
                elif glue:
                    e = min(ln.run_end(j), end)
                    e = shell_end(j, e) if glue == "shell" else e
                    tok(j, trim(j, e), check=False)
                else:
                    break
                if e <= j:
                    break
                j = e
            k = bisect.bisect_left(ln.starts, j)
            if not single and k < stop and j < n and t[j].isspace() and t[ln.starts[k]] not in ",;})]":
                for a, b in ln.ws[k:stop]:  # 'a' and more words: all of it is the value
                    tok(a, min(b, end), check=False)
                return end
            return j
        if ln.inner(v) is not None:
            e = ln.token_end(v)
            tok(v, e)
            return e
        k = bisect.bisect_right(ln.starts, v) - 1
        first_end = min(ln.ws[k][1], end)
        first_end = shell_end(v, first_end) if glue == "shell" else first_end
        first = t[v:first_end]
        if _SCHEME.fullmatch(first) and k + 1 < stop:
            if authz:
                ref = scheme(v, end, authz=True) == "ref"  # Bearer ${TOKEN}, Bearer {{ token }}: evidence, kept whole
                for a, b in ln.ws[k + 2:stop] if not (single or ref) and first.lower() != "digest" else ():
                    tok(a, min(b, end), check=False)  # the rest of a value of several words
                return end
            if single:  # password: Bearer x in a pair line or prose: the scheme word and its token
                tok(v, first_end, check=False)
                tok(ln.ws[k + 1][0], min(ln.ws[k + 1][1], end))
                return min(ln.ws[k + 1][1], end)
        if single or k + 1 >= stop:
            if first not in ("(", "[", "{") and not _BLOCK.fullmatch(first):
                tok(v, first_end)
            return first_end
        words = [(v, first_end)] + [(a, min(b, end)) for a, b in ln.ws[k + 1:stop]]
        whole = t[v:words[-1][1]]
        if _DEFAULTED.fullmatch(whole) or re.search(r"[\"']", whole) and _template_literals(whole) is not None:
            value(v, words[-1][1])
        elif not (_evidence(whole) or _placeholder(whole)):
            for w in words:
                tok(*w, check=False)
        return end

    def callee(o):
        """The name called by the `(` at o, or ''."""
        j = o
        while j > 0 and t[j - 1] in " 	":
            j -= 1
        k = j
        while k > 0 and (t[k - 1].isalnum() or t[k - 1] in "_$."):
            k -= 1
        return "" if t[k:j] in _KEYWORDS else t[k:j]

    def interpolated(sp):
        """End of the string a value literal sp starts. When an inner quote cut an interpolation its contents open
        ("#{ENV.fetch(" of "#{ENV.fetch("PW", "x")}"), the string runs on past the inner literals to its own closing
        quote, all of it masked."""
        d = sum(t.count(c, sp[1], sp[2]) for c in "([{") - sum(t.count(c, sp[1], sp[2]) for c in ")]}")
        j, q, lim = sp[2], t[sp[2]:sp[2] + 1], min(n, sp[2] + 400)  # shortcut: 400 characters, which keeps it linear
        while d > 0 and q in ("'", '"', "`") and j < lim:
            c = t[j]
            if c in "\"'`":  # an inner literal
                j = t.find(c, j + 1, lim) + 1 or lim
                continue
            d, j = d + (c in "([{") - (c in ")]}"), j + 1
            if d == 0:  # the string's text after the interpolation: its closing quote, or another interpolation
                while j < lim and t[j] not in (q, "{"):
                    j += 1
                if j < lim and t[j] == q:
                    edits.append((sp[1], j))
                    return j + 1
                d, j = 1, j + 1
        return sp[3]

    def joined(j, authz):
        """Mask the literals joined to a credential literal ending at j: "a""b", "a" "b", "a" + "b", and a lookup
        call's defaults after a +: "Bearer " + os.getenv("T", "x")."""
        while j < n:
            g = _JOIN.match(t, j)
            if g.end() in ln.at and not ln.at[g.end()][4]:
                lit(ln.at[g.end()], authz=authz)
                j = ln.at[g.end()][3]
                continue
            call = _LEAD_CALL.match(t, g.end()) if "+" in t[j:g.end()] else None
            if call and _LOOKUP.search(call.group(1) + "("):
                close = ln.close_of(call.end() - 1)
                k = bisect.bisect_left(ln.top_starts, call.end()) + 1  # its first literal is the name looked up
                k = max(k, defaults[0])  # literals an earlier call's walk passed are masked already
                while k < len(ln.tops) and ln.tops[k][3] <= close:
                    lit(ln.tops[k])
                    k += 1
                defaults[0] = k
            return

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
    for m in _URL_PW.finditer(t) if "://" in t else ():
        tok(*m.span(1))
    for sp in ln.tops if "@" in t else ():  # "root:password@tcp(db:3306)/app"
        m = _DSN.match(t, sp[1], sp[2])
        if m:
            tok(*m.span(1))
    # auth schemes only where an authorization is written: an Authorization header, a literal that starts with one
    for m in _AUTH_HEADER.finditer(t) if "uthorization" in t or "UTHORIZATION" in t else ():
        sp = ln.inner(m.end())
        scheme(m.end(), sp[2] if sp is not None else ln.comment, authz=True)
    for sp in ln.spans:  # "Bearer x" is a credential; "Bearer token required" (three words or more) is prose
        words = t[sp[1]:sp[2]].split(None, 2) if _SCHEME_WORD.match(t, sp[1], sp[2]) else ()
        if words and (len(words) < 3 or "=" in words[1]):
            scheme(sp[1], sp[2])
    # rule 3: NAME=token or NAME: token inside a literal
    for m in ln.names:
        sp = ln.inner(m.start())
        op = _INNER_OP.match(t, m.end(), sp[2]) if sp is not None and m.end() <= sp[2] else None
        if not op:
            continue
        p, authz = op.end(), _authz(m.group())
        if inner_lit(p, sp, authz):
            continue
        e = ln.token_end(p)
        word = t[p:e]
        if _SCHEME.fullmatch(word) and authz:  # "X-Auth: Bearer x": the credential after the scheme
            scheme(p, sp[2], authz=True)
        elif _SCHEME.fullmatch(word):  # "API_TOKEN=Bearer x": under a credential name the scheme and the token after it
            tok(p, e, check=False)
            q = e + len(t[e:sp[2]]) - len(t[e:sp[2]].lstrip())
            if e < q < sp[2]:
                tok(q, ln.token_end(q), check=False)
        elif word and not _placeholder(word.split("&")[0], sql=True) and word.strip("\"'`(){}[],;+") not in ("", MARK):
            tok(p, e)
    # name/value pairs, XML elements, #define, command-line flags: every file type
    for m in _PAIR.finditer(t) if "value" in t.lower() else ():
        if _sensitive(m.group(2), ln.code) and (not ln.code or m.end() in ln.at):  # in code an unquoted value is code
            value_at(m.end(), authz=_authz(m.group(2)))
    for m in _XML.finditer(t) if "</" in t else ():
        v = m.group("v").strip()
        if _sensitive(m.group("tag"), ln.code) and v and v != MARK and not _evidence(v):
            edits.append(m.span("v"))
    for m in _DEFINE.finditer(t) if "define" in t else ():
        if _sensitive(m.group(1), ln.code) and m.end() in ln.at:
            lit(ln.at[m.end()], authz=_authz(m.group(1)))
    for m in _names(ln):  # --password=x, --token x
        sep = _FLAG_SEP.match(t, m.end()) if m.group().startswith("-") else None
        if sep and sep.end() < n and t[sep.end()] != "-":
            value_at(sep.end(), authz=_authz(m.group()))
    for m in _FLAG_USER.finditer(t) if "-u" in t else ():
        tok(m.end(), ln.token_end(m.end()))
    for m in _SQL_PW.finditer(t):  # SQL: PASSWORD 'x', IDENTIFIED BY 'x', SET PASSWORD FOR u = 'x', also in a literal
        sp = ln.inner(m.start())
        if sp is None and m.end() in ln.at:
            lit(ln.at[m.end()], sql=True)
        elif sp is not None:
            inner_lit(m.end(), sp)
    if kind == "dockerfile":
        legacy = _LEGACY_ENV.match(t)
        if legacy and _sensitive(legacy.group(1)) and "=" not in legacy.group(1):
            value_at(legacy.end(), single=False, authz=_authz(legacy.group(1)))
    # rules 1 and 2: a sensitive key or name and its value
    if line_kind in _CONFIG_KINDS:
        # a value runs to the line's end, to its comma or brace in a one-line object, or in name=value pair lines
        # (ENV, Environment=, INI inventories) to the next name=value word
        pairs = kind in ("dockerfile", "inventory") or t.lstrip().startswith("Environment=")
        covered, values = -1, []
        for m, op, key in _keys(ln, _OP_PLAIN):
            if m.start() >= covered and op.group("op") in ("=", ":", ":="):
                end = ln.value_end(m.start(), ln.comment)
                if pairs:
                    i = bisect.bisect_right(ln.starts, op.end())
                    while i < len(ln.ws) and ln.ws[i][0] < end and (not _PAIR_WORD.match(t, ln.ws[i][0])
                                                                      or ln.inner(ln.ws[i][0]) is not None):
                        i += 1  # a k=v inside a literal is part of the value
                    end = ln.ws[i][0] if i < len(ln.ws) and ln.ws[i][0] < end else end
                covered = value_at(op.end(), single=False, authz=_authz(m.group()), end=end)
                values.append((op.end(), covered))
        for m in ln.authz:  # AUTH_HEADER=Basic x, {"auth_header": "bearer x"}: a name about authorization holding a scheme
            sp = ln.inner(m.start())
            k = bisect.bisect_right(values, (m.start(), n)) - 1
            if sp is not None and (m.start(), m.end()) != sp[1:3] or k >= 0 and m.start() < values[k][1]:
                continue  # inside a literal or another key's value
            op = _OP_PLAIN.match(t, sp[3] if sp else m.end())
            sp = ln.at.get(op.end()) if op else None
            if op:
                scheme(sp[1], sp[2], authz=True) if sp else scheme(op.end(), ln.value_end(m.start(), ln.comment), authz=True)
    else:
        fallbacks = [m.end() for m in _FALLBACKS.finditer(t) if m.end() in ln.at]
        stops = [i for i, c in enumerate(t) if c == ";" and ln.owner[i] is None] if ";" in t else []
        bracketed = -1
        for m, op, key in _keys(ln, _OP_CODE):
            v, o = op.end(), op.group("op")
            authz = _authz(m.group())
            if v in ln.at:
                lit(ln.at[v], authz=authz)
                joined(interpolated(ln.at[v]), authz)
            elif o in ("=", ":", ":=") and v < n and t[v] in "([" and v >= bracketed:
                bracketed = ln.close_of(v)  # each bracket's literals once: a nested name's lie within
                for sp in ln.tops[bisect.bisect_right(ln.top_starts, v):]:
                    if sp[0] >= bracketed:
                        break
                    if sp[3] <= bracketed:
                        lit(sp, authz=authz)
            elif _NUMBER.match(t, v):  # PIN = 1234, if pin == 1234:, 'pin' => 1234
                tok(v, _NUMBER.match(t, v).end())
            if o in ("=", ":", ":=") and v not in ln.at:  # NAME = lookup or "default"
                f = bisect.bisect_left(fallbacks, v)
                stop = bisect.bisect_left(stops, v)
                if f < len(fallbacks) and (stop == len(stops) or fallbacks[f] < stops[stop]):
                    lit(ln.at[fallbacks[f]])
        tf = _TF_VAR.match(t) if "variable" in t else None
        if tf and _sensitive(tf.group(1), True):  # variable "db_password" { default = "x" }: up to its }
            d = _TF_DEFAULT.search(t, tf.end(), ln.close_of(tf.end() - 1))
            if d and d.end() in ln.at:
                lit(ln.at[d.end()])
        lead, walked, callees = n - len(t.lstrip()), -1, {}
        for m in ln.names:  # props.put("password", "x"), define('DB_PASSWORD', 'x'): the literal arguments after it
            sp = ln.inner(m.start())
            if sp is None or sp[4] or (m.start(), m.end()) != (sp[1], sp[2]) or sp[0] < walked:
                continue  # a literal an earlier name's walk passed is walked already
            o = ln.enclosing(sp[0])
            if o not in callees:  # the call and whether it logs, once per bracket
                c = (callee(o) if t[o] == "(" else "") if o is not None else after_call if sp[0] == lead else ""
                callees[o] = c, bool(c and _LOGGY.search(c))
            call, loggy = callees[o]
            j = sp[3]
            while call:
                arg = _ARG_SEP.match(t, j)
                nx = ln.at.get(arg.end()) if arg else None
                body = t[nx[1]:nx[2]] if nx else ""
                if not nx or loggy and " " in body:
                    break
                lit(nx, authz=_authz(m.group()))
                j = walked = nx[3]
        for m in ln.authz:  # auth_header = 'bearer x': a name about authorization holding a scheme
            sp = ln.inner(m.start())
            op = _OP_CODE.match(t, sp[3] if sp else m.end()) if sp is None or (m.start(), m.end()) == sp[1:3] else None
            if op and op.end() in ln.at:
                scheme(ln.at[op.end()][1], ln.at[op.end()][2], authz=True)
        for m in _names(ln):
            sp = ln.inner(m.start())
            if sp is None or (m.start(), m.end()) == (sp[1], sp[2]):
                end = sp[3] if sp is not None else m.end()
                fb = _FALLBACK.match(t, end)  # os.environ.get("API_KEY") or "default"
                if fb and fb.end() in ln.at:
                    lit(ln.at[fb.end()])
                flag = sp is not None and m.group().startswith("-")
                o = ln.enclosing(sp[0]) if flag else None
                c = (after_call if o is None else callee(o) if t[o] == "(" else "") if flag else ""
                if c and _OPTION.search(c):  # add_argument("--password", default="x"), Typer's Option("x", "--token")
                    a, close = (lead, n) if o is None else (o + 1, ln.close_of(o))
                    f = bisect.bisect_left(fallbacks, end)
                    if f < len(fallbacks) and fallbacks[f] < close:
                        lit(ln.at[fallbacks[f]])
                    fst = ln.at.get(_BLANK.match(t, a).end()) if c.endswith("Option") else None
                    if fst and not t.startswith("-", fst[1]):
                        lit(fst)
                # a lookup call's default: getenv("API_KEY", "x"), config("API_KEY", cast=str, default="x")
                elif sp is not None and (_LOOKUP.search(t, max(0, sp[0] - 80), sp[0])
                                         or after_call and sp[0] == lead and _LOOKUP.search(after_call + "(")):
                    arg = _CALL_ARG.match(t, end)
                    paren = t.rfind("(", 0, sp[0])
                    close = ln.close_of(paren) if paren >= 0 else n
                    f = bisect.bisect_left(fallbacks, end)
                    if arg and arg.end() in ln.at:
                        lit(ln.at[arg.end()])
                    elif f < len(fallbacks) and fallbacks[f] < close:
                        lit(ln.at[fallbacks[f]])
        if line_kind == "prose":
            walked = 0  # a walk that starts inside an earlier one stops where that one stopped: each word walked once
            for m, op, key in _keys(ln, _OP_PROSE):
                v = op.end()
                k = bisect.bisect_right(ln.starts, v) - 1
                if k >= 0 and v < ln.ws[k][1] and re.fullmatch(r"[*_~|]+", t[v:ln.ws[k][1]]):
                    v = ln.starts[k + 1] if k + 1 < len(ln.starts) else n  # emphasis before the value
                masked = len(edits)
                e = value_at(v, authz=_authz(m.group()))
                k = bisect.bisect_left(ln.starts, e)
                if k < walked:
                    k, e = walked, ln.ws[walked - 1][1]
                # DB_PASSWORD=correct horse battery: the words after a masked first word, up to a clause's end, a
                # stop word or the next NAME= word
                while (op.group("op") == "=" and v not in ln.at and v < e and len(edits) > masked and k < len(ln.ws)
                       and ln.starts[k] < ln.comment and t[e - 1] not in ".,;:!?)"
                       and t[ln.starts[k]:ln.ws[k][1]].lower() not in _PROSE_STOP and not _PAIR_WORD.match(t, ln.starts[k])):
                    tok(*ln.ws[k])
                    e, k = ln.ws[k][1], k + 1
                walked = max(walked, k)
            for m in ln.names:  # the api_key ab12cd34 was rotated, password 'x' is hardcoded, sets `token` to `x`
                sp = ln.inner(m.start())
                if sp is not None and (sp[4] or (m.start(), m.end()) != (sp[1], sp[2])) or m.group().lower() in _VERBS:
                    continue
                w = _PROSE_NEXT.match(t, sp[3] if sp is not None else m.end())
                p = w.end() if w else n
                if p in ln.at:
                    lit(ln.at[p])
                elif p < n and ln.run[p] is not None:
                    word = t[p:ln.run_end(p)].rstrip(".,;:!?)")
                    if len(word) >= 6 and re.search(r"\d", word) and re.search(r"[A-Za-z]", word) and not _evidence(word):
                        tok(p, p + len(word), check=False)
            if t.lstrip().startswith("|"):  # a table row: | NAME | description | value |
                bars = [i for i, c in enumerate(t) if c == "|" and ln.owner[i] is None]
                cells = list(zip(bars, bars[1:]))
                first = next((i for i, (a, b) in enumerate(cells) if _IDENT.fullmatch(t[a + 1:b].strip().strip("*_`~ "))
                              and _sensitive(t[a + 1:b].strip().strip("*_`~ "), ln.code)), None)
                for a, b in cells[first + 1:] if first is not None else ():
                    words = [(a + 1 + w.start(), a + 1 + w.end()) for w in re.finditer(r"[^\s|]+", t[a + 1:b])]
                    if any(w[0] in ln.at for w in words):  # | NAME | `a b` s3cret |: the literals and the words after
                        for w in words:
                            sp = ln.inner(w[0])  # a word inside a literal an earlier word opened
                            if sp is None and w[0] in ln.at:
                                sp = ln.at[w[0]]
                                lit(sp)
                            if (sp[3] if sp else w[0]) < w[1]:
                                tok(sp[3] if sp else w[0], w[1])
                    elif len(cells) == 2:  # | NAME | value |: the whole cell
                        for w in words:
                            tok(*w)
                    elif len(words) == 1 and t[words[0][0]:words[0][1]].lower() not in _TYPE_WORDS:
                        tok(*words[0])  # one word is a value; several are a description
    if line_kind in ("shell", "make"):
        for m in _SHELL.finditer(t):
            if _sensitive(m.group(1)) and ln.inner(m.start(1)) is None:
                if not t.startswith("$(", m.end()):
                    value_at(m.end(), authz=_authz(m.group(1)))
                    continue
                e = ln.close_of(m.end() + 1)  # $(cmd args): each word as in config; of paths and flags, a reference
                if not _evidence(t[m.end():e]):
                    k = bisect.bisect_right(ln.starts, m.end()) - 1
                    for a, b in [(m.end(), ln.ws[k][1])] + ln.ws[k + 1:bisect.bisect_left(ln.starts, e)]:
                        tok(a, min(b, e), check=False)
    if line_kind == "make" and not recipe:
        m = _MAKE.match(t)
        if m and _sensitive(m.group(1)):
            value_at(m.end(), single=False, authz=_authz(m.group(1)))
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


def _literal_only(line, comment=None, brackets=False):
    """True when line holds only quoted literals joined by commas or +, maybe the brackets that close the value and a
    trailing comment (whose own quotes do not count); brackets: any round or square brackets, and maybe no literal."""
    ln = _Line(line, comment)
    tops = [sp for sp in ln.tops if sp[0] < ln.comment]
    gaps = [line[a[3]:b[0]] for a, b in zip([(0, 0, 0, 0)] + tops, tops + [(ln.comment,) * 4])]
    if brackets:
        return not "".join(gaps).strip(" \t,+;()[]")
    return bool(tops) and not "".join(gaps[:-1]).strip(" \t,+") and not gaps[-1].strip(" \t,+;)]}")


def _next_line(lines, after):
    return next((j for j in after if lines[j].strip()), None)


@functools.lru_cache(maxsize=4096)
def _depths(text, comment):
    """(net bracket depth change, lowest depth reached) over one line's code outside its literals and comment."""
    tops = [sp for sp in literal_spans(text) if not sp[4]]
    starts, end = [sp[0] for sp in tops], len(text)
    for m in comment.finditer(text) if comment is not None else ():
        k = bisect.bisect_right(starts, m.start()) - 1
        if k < 0 or tops[k][3] <= m.start():
            end = m.start()
            break
    d = low = i = 0
    for a, _, _, e, _ in tops + [(end, 0, 0, end, 0)]:
        for c in text[i:min(a, end)]:
            if c in "([{":
                d += 1
            elif c in ")]}":
                d -= 1
                low = min(low, d)
        i = max(i, e)
        if i >= end:
            break
    return d, low


def _close_line(lines, j, comment, closes, last=False):
    """Index of the line that closes the brackets line j opens (last: only the last one it opens); j when it opens none
    or they never close. closes caches the whole file's answers, found in one pass on first use."""
    if not closes:
        closes[None], stack, d = None, [], 0
        for k, text in enumerate(lines):
            net, low = _depths(text.rstrip("\r\n"), comment)
            while stack and stack[-1][1] >= d + low:
                closes[stack.pop()[0]] = k
            if net > 0:
                stack.append((k, d))
                if net > 1:
                    stack.append(((k,), d + net - 1))
            d += net
    if _depths(lines[j].rstrip("\r\n"), comment)[0] <= 0:
        return j
    return closes.get((j,), closes.get(j, j)) if last else closes.get(j, j)


def _code_end(ln):
    return ln.text[:ln.comment].rstrip()


def _opens(code):
    """True when a code line leaves a sensitive name's value to the next line: it ends in `NAME =`, `:=`, `=>` or a
    backslash, maybe with a type annotation (`apiToken: string =`), or holds only a key and a colon (`password:`,
    `"password":`; not `if user.password:`)."""
    tail = code[-200:]
    m = _NEXT_OPEN.search(tail) if tail.endswith(("=", "=>", "\\")) else \
        _KEY_COLON.fullmatch(code) if tail.endswith(":") else None
    if tail.endswith(("=", "\\")) and not (m and _sensitive(m.group(1), True)):
        m = _NEXT_TYPED.search(tail)  # tried second, so `if x: SECRET_KEY = \` still names SECRET_KEY
    return bool(m) and _sensitive(m.group(1), True)


def _next_value(lines, j, comment, closes):
    """(how, lines) of the value an opening line leaves to line j: a leading literal (and the literal lines a backslash
    joins to it), a bracket of literals through its close, or a lookup call through its close (its name stays). Any
    other expression is no value: its line keeps its own rules only."""
    if j is None:
        return None
    text = lines[j].rstrip("\r\n")
    lead = len(text) - len(text.lstrip())
    call = _LEAD_CALL.match(text)
    if text[lead:lead + 1] in ("(", "["):
        held = list(range(j, _close_line(lines, j, comment, closes) + 1))
        return (("strings", None), held) if all(_literal_only(lines[x], comment, True) for x in held) else None
    if call and _LOOKUP.search(call.group(1) + "("):
        held = list(range(j, _close_line(lines, j, comment, closes) + 1))
        name = next(((x, sp[0]) for x in held for sp in literal_spans(lines[x].rstrip("\r\n"))
                     if not sp[4] and (x > j or sp[0] >= call.end())), None)
        return ("lookup", name), held
    env = _LEAD_ENV.match(text)
    if env:  # the looked-up name stays; a fallback literal after it is masked
        return ("lookup", next(((j, sp[0]) for sp in literal_spans(text) if not sp[4] and sp[0] < env.end()), None)), [j]
    held = []
    while j is not None:
        spans = literal_spans(text)
        if not spans or spans[0][0] != lead:
            break
        held.append(j)
        code = _code_end(_Line(text, comment))
        if not code.endswith("\\") or _opens(code):  # a line that opens its own value ends this one
            break
        j = _next_line(lines, range(j + 1, len(lines)))
        text = lines[j].rstrip("\r\n") if j is not None else ""
        lead = len(text) - len(text.lstrip())
    return (("next", None), held) if held else None


def value_lines(lines, i, kind, ln=None, comment=None, closes=None):
    """(how, 0-based indices) of the lines after line i holding the multi-line value it opens under a sensitive
    name, or None: a YAML block scalar, a YAML plain scalar or sequence (config files), the string-literal lines
    of a `(` or `[` through its close, the lines of a triple-quoted or backtick string, or the `value:` line after
    `- name: NAME`. In code also the value a line ending in `NAME =`, `:=`, `=>` or a backslash, or holding only
    `NAME:`, leaves to the next line (_next_value), and the arguments after a call's name argument on its own line (a
    lookup call's through its close), and the default lines of a Terraform `variable "NAME" {` block through its close.
    A bracket that never closes holds no lines. A mapping is no value: its lines are judged by their own keys."""
    ln = ln or _Line(lines[i].rstrip("\r\n"), comment, _code(kind, lines[i]))
    line, after, closes = ln.text, range(i + 1, len(lines)), {} if closes is None else closes
    pair = _PAIR_NAME.match(line)
    if pair and _sensitive(pair.group(2), ln.code):
        j = _next_line(lines, after)
        return (("pair", None), [j]) if j is not None and _PAIR_VALUE.match(lines[j]) else None
    code = ln.code and kind not in ("shell", "make")
    arg = _ARG_LINE.fullmatch(_code_end(ln))
    if arg and _sensitive(arg.group(2), ln.code) and ln.code:  # getenv(\n "API_TOKEN",\n "default")
        b = next((j for j in range(i - 1, -1, -1) if lines[j].strip()), None)
        before = _code_end(_Line(lines[b].rstrip("\r\n"), comment)) if b is not None else ""
        call = _CALL_END.search(before, max(0, len(before) - 200))
        j = _next_line(lines, after)
        if not call or call.group(1) in _KEYWORDS or j is None:
            return None
        option = arg.group(2).startswith("-") and _OPTION.search(call.group(1))
        if option or _LOOKUP.search(call.group(1) + "("):  # to the call's close: every literal, an option's default=
            held = []
            for j in range(i + 1, _close_line(lines, b, comment, closes, last=True) + 1):
                nested = option and _CALL_END.search(lines[j].rstrip())
                if nested and _OPTION.search(nested.group(1)):
                    break  # option calls do not nest; also keeps crafted nesting linear
                held.append(j)
            return ("option" if option else "lookup", None), held
        return ("arg", call.group(1)), [j]
    tf = _TF_VAR.match(line) if code else None
    if tf and _sensitive(tf.group(1), True):  # variable "db_password" {\n  default = "x"\n}: through its matching }
        held = []
        for j in range(i + 1, _close_line(lines, i, comment, closes) + 1):
            if _TF_VAR.match(lines[j]):
                break  # variable blocks do not nest; also keeps nested crafted blocks linear
            held += [j] if _TF_DEFAULT.match(lines[j].lstrip()) else []
        return ("default", None), held
    if code and _opens(_code_end(ln)):  # const API_TOKEN =\n "x";  API_KEY = \\n "a" \\n "b";  password:\n "x"
        return _next_value(lines, _next_line(lines, after), comment, closes)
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
    if op.group("op") == ":" and (_BLOCK.fullmatch(rest) or not code and _BLOCK.fullmatch(rest.split(" ", 1)[0])):
        held = []
        for j in after:
            if lines[j].strip() and _indent(lines[j]) <= _indent(line):
                break
            if lines[j].strip():
                held.append(j)
        return ("block", None), held
    if rest in ("(", "["):
        k = _close_line(lines, i, comment, closes)
        return ("strings", None), [j for j in range(i + 1, k + 1) if _literal_only(lines[j].rstrip("\r\n"), comment)]
    if not rest and kind in ("config", "strict"):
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


@functools.lru_cache(maxsize=4096)
def _kept(body):
    """True for literal contents a multi-line value keeps, as a one-line value does: none, the mark, a placeholder or
    evidence (django.contrib.auth.Validator, read)."""
    return not body or body == MARK or _placeholder(body) or _evidence(body)


def _value_edits(ln, how, i):
    """Edits that mask line i of a multi-line value: its literals' contents (not evidence) and its other runs."""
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
    tops = [sp for sp in ln.tops if sp[0] < ln.comment and not _kept(t[sp[1]:sp[2]])]
    lead = len(t) - len(t.lstrip())
    if how[0] == "strings":
        return [(sp[1], sp[2]) for sp in tops]
    if how[0] == "arg":  # the default after a name argument, unless a log or option call's prose
        sp = ln.at.get(lead)
        return [(sp[1], sp[2])] if sp in tops and not (_LOGGY.search(how[1]) and " " in t[sp[1]:sp[2]]) else []
    if how[0] == "lookup":  # a lookup call's literal arguments but its name
        return [(sp[1], sp[2]) for sp in tops if (i, sp[0]) != how[1]]
    if how[0] == "option":  # an option call's default= literal
        ends = {m.end() for m in _FALLBACKS.finditer(t)}
        return [(sp[1], sp[2]) for sp in tops if sp[0] in ends]
    if how[0] == "default":  # a Terraform variable's default literal
        d = _TF_DEFAULT.match(t, lead)
        sp = ln.at.get(d.end()) if d else None
        return [(sp[1], sp[2])] if sp in tops else []
    if how[0] == "next":  # a literal leading the line and those joined to it
        out, j = [], lead
        while j in ln.at and not ln.at[j][4] and j < ln.comment:
            out += [ln.at[j][1:3]] if ln.at[j] in tops else []
            j = _JOIN.match(t, ln.at[j][3]).end()
        return out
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


def _mask_lines(lines, kind, comment=None):
    """(masked lines, a PEM body line None, aligned with lines; number of masks) for lines without line ends."""
    out, count, i, pending, call, closes = [None] * len(lines), 0, 0, {}, None, {}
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
        ln = _Line(line, comment, _code(kind, line))
        edits = _edits(ln, kind, call)
        for how in pending.get(i, ()):  # a multi-line value only adds masks to the line's own
            edits += _value_edits(ln, how, i)
        opened = value_lines(lines, i, kind, ln, comment, closes)
        for j in opened[1] if opened else ():
            pending.setdefault(j, set()).add(opened[0])  # nested values of one kind mask a line once
        out[i], n = _apply(line, edits)
        count += n
        # a call's arguments may start on the next line; a keyword opens no call
        c = _code_end(ln)
        m = _CALL_END.search(c, max(0, len(c) - 200))
        call = m.group(1) if m and m.group(1) not in _KEYWORDS else None
        i += 1
    return out, count


def mask_lines(lines, path=None, kind=None):
    """The masked form of each line (no line ends) of one file, None for a PEM body line the mask drops."""
    kind = kind or _kind(path, lines[0] if lines else None)
    return _mask_lines(lines, kind, _comment(path, kind))[0]


def mask_credentials(text: str, path=None, kind=None) -> tuple[str, int]:
    """Return (masked text, number of masks applied); path picks the file type's rules, or kind names them
    (prose, strict)."""
    lines = text.splitlines(keepends=True)
    bodies = [line.rstrip("\r\n") for line in lines]
    kind = kind or _kind(path, text)
    out, count = _mask_lines(bodies, kind, _comment(path, kind))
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
