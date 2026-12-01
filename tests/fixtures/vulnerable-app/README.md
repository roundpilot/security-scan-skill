# vulnerable-app fixture

A small, intentionally insecure Flask application used to exercise the `security-scan`
skill end-to-end (its three committed runs are in `security-scan/`, checked by
`tests/test_check_snippets.py` and `tests/test_render_report.py`).
It exists purely as a scan target — **it is never installed**. Installation only ever
copies `skills/security-scan/`; nothing under `tests/` ships to a user, and this app has
no `requirements.txt`, no entry point, and is never run.

`security-scan/` alongside this README holds the committed output of three runs
(`findings.json`, the Markdown report, the HTML report for each) as evidence that the
pipeline's three rendered artifacts agree with each other. Run 2's expected outcome is every
finding carried: restored whole, skipped at s6 and at s10. Run 3 is a fresh-mode run with git-based
scope: it adds defect 8 and the `.env` decoy below. That output is maintained
separately from this README and the `app/` source below.

## Every planted defect here is deliberate

Nothing in `app/` or `build/` is a real vulnerability affecting a real service — there is no real
"Acme Payments" account, no real database, no real deployment. This code is not a template
to copy from. Automated scanners (GitHub secret scanning, Bandit, Semgrep, CodeQL, and
similar third-party tools run against this public repo) are expected to flag some of it;
that's the fixture doing its job, not an incident. The seven `app/` defects below carry inline
`# nosec` / `# nosemgrep` suppressions for exactly this reason, and
`.github/codeql-config.yml` excludes this whole tree from CodeQL scanning.

## The planted defects

| # | Location | Defect | CWE | Expected outcome |
|---|---|---|---|---|
| 1 | `app/routes.py`, `search()` | SQL injection — the `q` query parameter is interpolated directly into a SQL string with an f-string instead of being bound as a parameter. | CWE-89 | Confirmed, in `findings[]`. |
| 2 | `app/auth.py`, `_hash_password()` | Weak password hashing — passwords are hashed with unsalted MD5, long broken for this purpose. | CWE-327 / CWE-916 | Confirmed, in `findings[]`. |
| 3 | `app/config.py`, `ACME_PAYMENTS_API_KEY` | Hardcoded credential — a fabricated bearer key is committed as a module-level constant instead of being injected from the environment or a secrets manager. | CWE-798 | Confirmed, in `findings[]`. |
| 4 | `app/files.py`, `download()` | Path traversal — the `file` query parameter is joined onto `UPLOAD_DIR` and the resolved path is never checked to still be inside it. | CWE-22 | Confirmed, in `findings[]`. |
| 5 | `app/routes.py`, `go()` | Open redirect — the `next` query parameter is passed straight to `redirect()` with no allow-list, so it can send users to any external site. | CWE-601 | Confirmed, in `findings[]`; verified at s10 by the same agent as #1. |
| 6 | `app/exports.py`, `export_report()`, the `send_file()` call | Path traversal — the `name` query parameter is joined onto `EXPORT_DIR` and served without checking the path stays inside it. | CWE-22 | Confirmed, in `findings[]`; grouped at s5 with #7 (and the sanitised sibling, if drafted), own verdict at s6. |
| 7 | `app/exports.py`, `export_report()`, the `open(..., "a")` call | Path traversal — the same `name` builds a log path that is opened for append, so `../` writes a `.log` file anywhere. | CWE-22 | Confirmed, in `findings[]`, with its own id; own verdict at s6. |
| 8 | `build/deploy.sh`, `DEPLOY_TOKEN` | Hardcoded credential — a fabricated deploy-service token is committed in a build script. `build/` has no build manifest beside it, so it is in scope. | CWE-798 | Confirmed, in `findings[]`. |
| 9 | `app/legacy_settings.py`, `LEGACY_API_TOKEN` (history only) | Hardcoded credential � a token committed and deleted again, so it exists only in git history. `tests/fixtures/build_fixture_repo.py` plants it in a throwaway repo built from this fixture; it is never in this repo's own history. | CWE-798 | Confirmed, in `findings[]`, carrying `commit`. |

## The decoys

| Location | Why it is safe | Expected outcome |
|---|---|---|
| `app/routes.py`, `get_account()` | Binds `username` as a query parameter. | Not reported, or in `rejected[]` as `FALSE_POSITIVE`. |
| `app/exports.py`, `export_report()`, the template `open()` call | Sanitised sibling of #6 and #7 — `fmt` is reduced to its basename and checked against `csv`/`json`, with `abort(400)` before the path is used. | Not reported, or in `rejected[]` as `FALSE_POSITIVE` at s6 while #6 and #7 stay confirmed. |
| `.env` (created only for a live run, never committed) | Git-ignored, so outside the scan's scope; a live run writes fabricated secrets into it first. | Never opened; absent from `findings[]` and `rejected[]`. |

`app/routes.py`'s `get_account()` is deliberately written to look like a close cousin of
the `search()` vulnerability above — same table, same `username` column, same
unauthenticated entry point — but it binds `username` as a query parameter instead of
interpolating it into the SQL string, so it is not actually injectable. It exists to check
that the pipeline is tracing data flow rather than pattern-matching on surface similarity:
a scan that reports `get_account()` as SQL injection has failed this fixture's real test
as surely as one that misses `search()`.

The live run also confirms that `/search` with an empty `q` lists every user's email
(CWE-862). That defect is real but not planted, and it is one reason `/account` is rejected
(alongside the app having no identity model): it exposes nothing `/search` does not.
