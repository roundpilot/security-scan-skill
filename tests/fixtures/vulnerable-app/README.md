# vulnerable-app fixture

A small, intentionally insecure Flask application used to exercise the `security-scan`
skill end-to-end (see `tests/test_finding_id.py` and the plan's Task 13 verification run).
It exists purely as a scan target — **it is never installed**. Installation only ever
copies `skills/security-scan/`; nothing under `tests/` ships to a user, and this app has
no `requirements.txt`, no entry point, and is never run.

`security-scan/` alongside this README holds that verification run's committed output
(`findings.json`, the Markdown report, the HTML report) as evidence that the pipeline's
three rendered artifacts agree with each other. That output is maintained separately from
this README and the `app/` source below.

## Every defect here is planted on purpose

Nothing in `app/` is a real vulnerability affecting a real service — there is no real
"Acme Payments" account, no real database, no real deployment. This code is not a template
to copy from. Automated scanners (GitHub secret scanning, Bandit, Semgrep, CodeQL, and
similar third-party tools run against this public repo) are expected to flag some of it;
that's the fixture doing its job, not an incident. The four defects below carry inline
`# nosec` / `# nosemgrep` suppressions for exactly this reason, and
`.github/codeql-config.yml` excludes this whole tree from CodeQL scanning.

## The four planted defects

| # | Location | Defect | CWE |
|---|---|---|---|
| 1 | `app/routes.py`, `search()` | SQL injection — the `q` query parameter is interpolated directly into a SQL string with an f-string instead of being bound as a parameter. | CWE-89 |
| 2 | `app/auth.py`, `_hash_password()` | Weak password hashing — passwords are hashed with unsalted MD5, long broken for this purpose. | CWE-327 / CWE-916 |
| 3 | `app/config.py`, `ACME_PAYMENTS_API_KEY` | Hardcoded credential — a fabricated bearer key is committed as a module-level constant instead of being injected from the environment or a secrets manager. | CWE-798 |
| 4 | `app/files.py`, `download()` | Path traversal — the `file` query parameter is joined onto `UPLOAD_DIR` and the resolved path is never checked to still be inside it. | CWE-22 |

## The decoy

`app/routes.py`'s `get_account()` is deliberately written to look like a close cousin of
the `search()` vulnerability above — same table, same `username` column, same
unauthenticated entry point — but it binds `username` as a query parameter instead of
interpolating it into the SQL string, so it is not actually injectable. It exists to check
that the pipeline is tracing data flow rather than pattern-matching on surface similarity:
a scan that reports `get_account()` as SQL injection has failed this fixture's real test
as surely as one that misses `search()`.
