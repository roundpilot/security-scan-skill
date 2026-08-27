# Security Scan Report — vulnerable-app

**Target:** `C:/Projects/AI/security-scan/tests/fixtures/vulnerable-app`
**Date:** 2026-08-27
**Files scanned:** 5 (Python / Flask / sqlite3)
**Run:** 2 (mode: additive; 1 prior run)

## 1. Executive summary

| Severity | Count |
|---|---|
| Critical | 0 |
| High | 2 |
| Medium | 2 |
| Low | 0 |
| Informational | 0 |
| **Total findings** | **4** |

Exploit chains identified: **2**. Positive controls observed: **2**. Findings rejected during
review (audit trail below): **0**.

**Coverage.** 1/1 planned chunk completed; 5/5 files in scope examined. Specialist lenses run:
`logic-bug`, `access-control`, `feature-abuse`, `obvious-things`, `crypto`. The same eight lenses
as run 1 were gated off as not applicable — see the Coverage section below. Run 2 used a single
confirmatory chunk covering all 5 files rather than run 1's 4 hypothesis-driven chunks (see
Coverage note); this is recorded, not silent.

All findings below are **triage candidates for human review, not confirmed vulnerabilities** —
see the closing note.

## 2. Findings

All four findings below are **carried** from run 1 (`first_seen_run: 1`) — the fixture is
unchanged since then, so this run re-confirmed the same four defects rather than discovering new
ones. Per cross-run memory rules, a carried finding skips a fresh adversarial-verify (s6) pass but
still goes through fact-verification (s10) every run.

### High severity

#### [HIGH] Unauthenticated SQL injection in username search — carried
- **id:** `bf10d8ad508e62ba` (first seen run 1)
- **CWE:** CWE-89
- **Location:** `app/routes.py:27-32` (source `app/routes.py:27`, sink `app/routes.py:31`)
- **CVSS:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`
- **Confidence:** 0.95

**Impact.** Any unauthenticated caller can alter the SQL executed against the `users` table and
UNION in the `password_hash` column, dumping every stored credential hash in one request — this
chains with the weak MD5 hashing below (Chain `a8354f591c6202cb`).

**Exploit scenario.** `GET /search?q=x' UNION SELECT username, password_hash, NULL FROM users--`.

**Preconditions:** Endpoint is reachable without authentication.

**Recommendation.** Replace the f-string at `app/routes.py:31` with a parameterised query.

```python
sql = f"SELECT id, username, email FROM users WHERE username LIKE '%{query}%'"
rows = conn.execute(sql).fetchall()
```

---

#### [HIGH] Unauthenticated path traversal in file download — carried
- **id:** `6ad6b64dcdc0379a` (first seen run 1)
- **CWE:** CWE-22
- **Location:** `app/files.py:18-27` (source `app/files.py:18`, sink `app/files.py:22`)
- **CVSS:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`
- **Confidence:** 0.95

**Impact.** An unauthenticated caller can read any file the server process can read, including the
application's own source (Chain `32b2ed53566cc009`).

**Exploit scenario.** `GET /download?file=../../app/config.py`.

**Preconditions:** Endpoint is reachable without authentication.

**Recommendation.** Resolve the joined path with `os.path.realpath` and reject requests that
escape `UPLOAD_DIR`.

```python
path = os.path.join(UPLOAD_DIR, filename)
```

### Medium severity

#### [MEDIUM] Hardcoded third-party API key in source — carried
- **id:** `9c121d305522f217` (first seen run 1)
- **CWE:** CWE-798
- **Location:** `app/config.py:15`
- **CVSS:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N`
- **Confidence:** 0.9

**Impact.** Anyone with repository read access can extract and reuse this credential against
Acme's live API.

**Recommendation.** Load the key from environment/secrets manager and rotate it.

```python
ACME_PAYMENTS_API_KEY = "acme_live_4f9c2b8e1a6d4f0b9c3e7a2d5f8b1c4e9f2b8e1a"
```

---

#### [MEDIUM] Passwords stored with unsalted MD5 — carried
- **id:** `2f50aa3ed56c9000` (first seen run 1)
- **CWE:** CWE-327
- **Location:** `app/auth.py:12-18` (source `app/auth.py:26`, sink `app/auth.py:18`)
- **CVSS:** `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N`
- **Confidence:** 0.9

**Impact.** Every stored password is crackable in bulk if the hash table is ever read by any
means, including the SQLi above (Chain `a8354f591c6202cb`). Also seen at `app/auth.py:30` and
`app/auth.py:60`.

**Recommendation.** Replace `hashlib.md5` with a salted, slow KDF (bcrypt/Argon2).

```python
def _hash_password(password):
    return hashlib.md5(password.encode("utf-8")).hexdigest()
```

## 3. Exploit chains

Both chains recur from run 1 with identical ids, because a chain's id is the hash of its ordered
step (finding) ids, and both findings in each chain carried forward unchanged.

### Chain `a8354f591c6202cb` — Unauthenticated SQLi dumps password hashes crackable via weak MD5
- **Severity:** CRITICAL — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`
- **Steps:** `bf10d8ad508e62ba` → `2f50aa3ed56c9000`

### Chain `32b2ed53566cc009` — Path traversal discloses hardcoded third-party API key
- **Severity:** HIGH — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`
- **Steps:** `6ad6b64dcdc0379a` → `9c121d305522f217`

No PoC pages were generated for either chain — see run 1's report for the reasoning, unchanged
this run.

## 4. Positive controls observed

Both controls from run 1 were re-confirmed unchanged:

- **Parameterised account lookup** — `GET /account` still binds `username` as a genuine SQL
  parameter. (`app/routes.py:52`)
- **Parameterised writes and lookups in auth.py** — `register()`/`login()` still bind parameters
  rather than building SQL by hand. (`app/auth.py:34-37`, `app/auth.py:54-56`)

## 5. Audit trail appendix — findings considered and rejected

No candidates were rejected this run. Unlike run 1 (which drafted, and correctly rejected, a
decoy at `/account` and a duplicate citation of the hardcoded key), run 2's single confirmatory
chunk did not re-raise either: both were already conclusively resolved against unchanged code, so
neither was re-drafted as a fresh candidate. This is an empty audit trail because nothing new was
argued, not because review was skipped — see Coverage below for what was actually examined.

## 6. Coverage

Lenses gated off this run, for the same reasons as run 1 (repository surface is unchanged):

| Lens | Reason |
|---|---|
| `wildcard` | 5 files in scope, below the 50-file gate threshold |
| `deserialization` | no deserializer API used |
| `batch-etl` | no CLI/batch/scheduler entry point |
| `iac` | no IaC/CI config files present |
| `ai-llm` | no LLM/agent/MCP SDK code |
| `client-side` | no SPA/extension/webview code |
| `web-protocol-auth` | no custom session/JWT/OAuth/SAML logic |
| `memory-safety` | pure Python, no native/unsafe memory code |

**Chunking note.** Run 1 planned 4 hypothesis-driven chunks (one hypothesis per suspected defect).
Run 2 planned a single confirmatory chunk covering the same 5 files instead: every finding from
run 1 is known-confirmed and none is contested, so per cross-run memory rules no chunk re-argued
an already-settled hypothesis from scratch — but a chunk still had to cover each file for s4 to
produce a matching candidate for s5 to stamp `carried` (carry-forward is not automatic; see
`references/cross-run.md`). No chunks were dropped and no files were skipped.

## 7. Since last run

Comparing this run's finding ids against the known-confirmed set from run 1:

- **New this run:** none.
- **Carried from a prior run:** all 4 findings — `bf10d8ad508e62ba`, `6ad6b64dcdc0379a`,
  `9c121d305522f217`, `2f50aa3ed56c9000` (all first seen in run 1, all still present and
  unchanged).
- **Apparently fixed (no longer detected):** none. Every id that was known-confirmed going into
  this run is still present in this run's `findings[]`.

Because every known-confirmed id is accounted for as `carried` and coverage shows 5/5 files
examined with no chunks or lenses dropped for time/budget, this run's silence on "apparently
fixed" reflects an actual clean comparison, not a run that didn't look.

## 8. Closing note

These are LLM-generated triage candidates requiring human review, not confirmed vulnerabilities;
the call-graph/reachability reasoning behind them is a best-effort textual read, not a compiled
one, and can miss dynamic dispatch, reflection, and framework routing.
