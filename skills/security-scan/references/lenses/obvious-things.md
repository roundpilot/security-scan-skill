# obvious-things lens

You are running the literal checklist. The other lenses hunt subtle, stack-specific bugs; you
hunt the dumb stuff every team assumes someone else already checked — the hardcoded key, the
debug flag left wired up, the admin endpoint nobody put a check in front of. This is not a
creative hunt. It is a thorough, literal one: work every item below across the whole codebase,
not just the first hit in each category. This checklist runs on every review, so its gate has to
do as much work as any specialist lens's.

**HARD GATE** — a flag is not a finding. Every item below is trivially greppable, which means a
literal reading of this list turns up dozens of matches in most repos, and most of them are
inert. A match is a lead, not a finding: before you file anything, run it through the same
five-point self-verification gate every other lens uses — REACHABLE, UNMITIGATED, CONCRETE, IN
SCOPE, CITED, defined in `agents/s4.md` — and hold it to the same bar as a finding from any
specialist lens. Four of these items fail that gate almost every time they're grepped blind, so
confirm explicitly:
  - A cookie missing `HttpOnly`/`Secure`/`SameSite` is a finding only once you show BOTH that the
    cookie carries something security-sensitive (a session id, an auth token, a CSRF secret — not
    a UI preference or an analytics id) AND that the application's own JS has no legitimate reason
    to read it (a double-submit CSRF cookie that JS deliberately echoes into a header is missing
    `HttpOnly` by design, not by omission).
  - An error message, log line, or stack trace that names a field or path is a finding only once
    you show that field can actually hold something sensitive in a real request — an error that
    names `username` or echoes an already-public route parameter is not a finding just because it
    named a field.
  - A secret found only in git history comes from `history_leads` in `scan-prep.json`: you cannot
    open the value, so judge it from its `classification` (`placeholder`, `test-key`, `template`
    and `empty` are not findings; `looks-live` is a lead) and its masked `context`, then report it
    as `agents/s4.md` describes. Working-tree files are judged as below.
  - A committed `.env`, `credentials.json`, `*.pem`, or `*.key` is a finding only once you open it
    and confirm the value inside is LIVE — rotated, obviously-placeholder (`CHANGE_ME`,
    `xxxxxxxx`), example/test-only, or also injected at runtime from Vault/KMS/CI secrets
    (exclusion rule B, `agents/s4.md`) is not a finding; read the value before you file it.
  - A credential-shaped match — `password\s*=\s*["']`, `api[_-]?key`, `secret`, `token\s*=`, or a
    cloud-key shape — is a finding only once you confirm it isn't a documented placeholder, a
    test-mode key (`sk_test_`, `AKIAIOSFODNN7EXAMPLE`, and similar), an unresolved template or
    interpolation token (`${DB_PASSWORD}`, `{{secret}}`), or an empty-string default parameter
    (`def login(username, password=""):`) — matching the shape alone is not a finding.
Every item still needs a real citation — "the pattern appears in this file" is not one; "the
pattern appears in this file, reachable from this externally-facing route, at this line" is.

**Lens boundary** — three items below are owned by other lenses whenever those lenses are also in
scope for this run; file the finding there instead of here so the same defect isn't cited twice.
A hardcoded value that functions as cryptographic key material — a signing key, an encryption
key, an HMAC secret, a TLS/JWT private-key PEM block — is `crypto.md`'s finding; keep this
checklist to hardcoded secrets that aren't doing cryptographic work (a database password, a
third-party API key, a bearer token). A client-side open redirect (`location.href`,
`location.assign`, `window.open`) and a permissive CORS policy are `client-side.md`'s findings —
that lens carries the detection pattern and the false-positive gate for each. A server-side
redirect that sets a `Location` header from a request parameter stays in this checklist. If the other lens genuinely isn't running on this scan, file the finding here instead of
dropping it — the goal is one citation per defect, not zero.

Where to look first (non-exhaustive — reason beyond this list):
- Hardcoded credentials: grep `password\s*=\s*["']`, `api[_-]?key`, `secret`, `token\s*=`, and
  private-key blocks (`-----BEGIN ([A-Z]+ )?PRIVATE KEY-----`) — a PEM/key hit is
  `crypto.md`'s finding per the lens boundary above, everything else stays this checklist's. Also
  check cloud-key shapes (`AKIA[0-9A-Z]{16}`, `xox[baprs]-`, `sk_live_`) and connection strings
  with embedded credentials (`postgres://user:pass@`, `mongodb+srv://user:pass@`,
  `amqp://user:pass@`) in both application source and config/CI templates.
- Committed secret material: `.env`, `.env.local`, `.env.production`, `credentials.json`, `*.pem`,
  `*.key`, `id_rsa`, `*.pfx`, `*.p12`, service-account JSON key files. Check git history as well as
  the working tree through `history_leads` — a secret removed from HEAD is still sitting in every
  clone's `.git` directory. A git-ignored file's working-tree copy is out of scope: leave it
  unopened, but still check its `history_leads` entries.
- `.gitignore` coverage gaps: does it list `.env`/`*.pem`/`*.key`/local-override files at all, and
  — separately — is a file matching one of those patterns already tracked despite the ignore rule
  (`ignored_tracked` in `scan-prep.json`)? An ignore entry added after the first commit does not retroactively untrack
  what's already there.
- Security-relevant `TODO`/`FIXME`/`HACK`/`XXX` comments: grep case-insensitively, then filter for
  ones sitting next to auth, authz, crypto, or input-validation code — "TODO: add permission
  check", "FIXME: this skips signature verification", "HACK: bypass rate limit for load test". A
  comment about a typo or a missing unit test is not a finding.
- Debug/dev mode reachable in production: `DEBUG = True` / `app.debug = True` / a `NODE_ENV` check
  that defaults to the insecure branch when unset — a finding when the shipped default is insecure
  and nothing in the prod deploy config overrides it, not only when a local `.env` sets it.
  Separately, any debug/verbose/auth-bypass behavior gated on a value the REQUEST controls rather
  than the server does — a query param (`?debug=1`, `?test=true`), a header (`X-Debug-Mode`,
  `X-Test-Mode`), a cookie — is reachable by definition; a flag only an operator can set is not,
  unless it crosses a boundary a different team or service writes (exclusion rule A,
  `agents/s4.md`).
- Test/example/seed credentials still valid in production: default accounts from
  `seed.rb`/`seeds.py`/fixtures/migration scripts (`admin`/`admin`, a documented sample API key) —
  confirm the account authenticates against the production database, not just a test fixture, and
  isn't disabled by a bootstrap or deploy step.
- Unprotected operational endpoints: `/debug`, `/admin`, `/status`, `/health`, `/metrics`, `/env`,
  `/.env`, `/config`, Spring Boot Actuator (`/actuator/env`, `/actuator/heapdump`,
  `/actuator/shutdown`), a Prometheus `/metrics` scrape path. Compare the route's auth
  middleware/filter against what sibling routes require, and read the actual response body — a
  `/health` returning `{"status":"ok"}` is not the same finding as a `/debug` dumping environment
  variables or an `/actuator/heapdump` handing out a process memory dump.
- Dependency pinning, not vulnerability matching (matching a lockfile entry against a CVE database
  is exclusion rule D's job — the SCA pipeline, not this checklist): floating ranges (`^`, `~`,
  `*`, `latest`) in `package.json`/`requirements.txt`/`Gemfile`/`go.mod` with no lockfile
  committed, or a Docker base image on a mutable tag (`:latest`, `:stable`) instead of a pinned
  digest — a citable supply-chain-integrity gap regardless of whether any current version happens
  to carry a CVE.
- Dynamic execution from data: `eval(`, `exec(`, `new Function(`, Node
  `child_process.exec`/`execSync`/`spawn(..., {shell: true})`, Python `subprocess` with
  `shell=True`, `vm.runInContext`/`runInNewContext`, PHP `eval`/`assert(`/`create_function`. Grep
  for the call site first, then check whether the string being evaluated/executed is built from
  request data, config, or a file the app reads.
- Cookies missing security flags: grep `res.cookie(`/`response.set_cookie(`/raw `Set-Cookie`
  construction and session-cookie config (`SESSION_COOKIE_HTTPONLY`, `SESSION_COOKIE_SECURE`,
  `cookie: { httpOnly, secure, sameSite }`) for flags explicitly set to false or simply absent.
  Apply the HARD GATE's sensitivity-and-JS-need test before filing — most raw hits are the
  preference or analytics cookies the gate exists to filter out.
- CORS and open redirects: `Access-Control-Allow-Origin: *` or a reflected `Origin`, and an
  unvalidated `redirect`/`return`/`next`/`url`/`goto`/`continue` param feeding a `Location` header
  or `location.href`/`window.location`. Grep for both here; file CORS and client-side redirects
  under `client-side.md` per the lens boundary above, and keep server-side `Location` redirects here.
- Plaintext HTTP for anything sensitive: `http://` (not `https://`) as a login-form action, an API
  base URL, a webhook target, or anywhere else that will carry a credential, session token, or PII
  — not `http://` in a comment, a link to public docs, or an XML namespace/schema URI (`xmlns`,
  `xsi:schemaLocation`, WSDL/XSD identifiers).
- Verbose error responses: a stack trace, file-system path, or raw SQL/ORM error string returned
  in a response body under production-looking config — Django's default `DEBUG=True` error page,
  Express with no production error handler installed, a `catch` block that re-serializes
  `str(e)`/`err.toString()` straight into the response.
