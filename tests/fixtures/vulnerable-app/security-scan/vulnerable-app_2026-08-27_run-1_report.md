# Security Scan Report — vulnerable-app

**Target:** `/home/dev/security-scan-skill/tests/fixtures/vulnerable-app`
**Date:** 2026-08-27
**Files scanned:** 5 (Python / Flask / sqlite3)
**Run:** 1 (mode: additive; 0 prior runs)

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
review (audit trail below): **2**.

**Coverage.** 4/4 planned chunks completed; 5/5 files in scope examined. Specialist lenses run:
`logic-bug`, `access-control`, `feature-abuse`, `obvious-things`, `crypto`. Eight lenses were
gated off as not applicable — see the Coverage section below.

All findings below are **triage candidates for human review, not confirmed vulnerabilities** —
see the closing note.

## 2. Findings

All four findings below are newly confirmed this run (`status: new`, `first_seen_run: 1`) — each
passed both adversarial verification (s6) and fact-verification (s10); `verification.verified_by`
records both stages for every finding below.

### High severity

#### [HIGH] Unauthenticated SQL injection in username search
- **id:** `0d8fb43b27bc77bd`
- **CWE:** CWE-89
- **Location:** `app/routes.py:27-32` (source `app/routes.py:27`, sink `app/routes.py:31`)
- **CVSS:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`
- **Confidence:** 0.95

**Impact.** Any unauthenticated caller can alter the SQL executed against the `users` table and
UNION in the `password_hash` column, dumping every stored credential hash in one request — this
chains with the weak MD5 hashing below (Chain `0725a1daa36abbcb`).

**Exploit scenario.** `GET /search?q=x' UNION SELECT username, password_hash, NULL FROM users--`.

**Preconditions:** Endpoint is reachable without authentication.

**Recommendation.** Replace the f-string at `app/routes.py:31` with a parameterised query.

```python
sql = f"SELECT id, username, email FROM users WHERE username LIKE '%{query}%'"
rows = conn.execute(sql).fetchall()
```

---

#### [HIGH] Unauthenticated path traversal in file download
- **id:** `11cf639277f83687`
- **CWE:** CWE-22
- **Location:** `app/files.py:18-27` (source `app/files.py:18`, sink `app/files.py:22`)
- **CVSS:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`
- **Confidence:** 0.95

**Impact.** An unauthenticated caller can read any file the server process can read, including the
application's own source (Chain `cc1282af29655bbe`).

**Exploit scenario.** `GET /download?file=../../app/config.py`.

**Preconditions:** Endpoint is reachable without authentication.

**Recommendation.** Resolve the joined path with `os.path.realpath` and reject requests that
escape `UPLOAD_DIR`.

```python
path = os.path.join(UPLOAD_DIR, filename)
```

### Medium severity

#### [MEDIUM] Hardcoded third-party API key in source
- **id:** `950da6df3a569e17`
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

#### [MEDIUM] Passwords stored with unsalted MD5
- **id:** `5a64e98f5aacf062`
- **CWE:** CWE-327
- **Location:** `app/auth.py:12-18` (source `app/auth.py:26`, sink `app/auth.py:18`)
- **CVSS:** `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N`
- **Confidence:** 0.9

**Impact.** Every stored password is crackable in bulk if the hash table is ever read by any
means, including the SQLi above (Chain `0725a1daa36abbcb`). Also seen at `app/auth.py:30` and
`app/auth.py:60`.

**Recommendation.** Replace `hashlib.md5` with a salted, slow KDF (bcrypt/Argon2).

```python
def _hash_password(password):
    """Hash a plaintext password for storage.

    Uses MD5 with no per-user salt -- fast to compute and long since
    broken for this purpose, which is exactly why it is here.
    """
    return hashlib.md5(password.encode("utf-8")).hexdigest()
```

## 3. Exploit chains

### Chain `0725a1daa36abbcb` — Unauthenticated SQLi dumps password hashes crackable via weak MD5
- **Severity:** CRITICAL — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`
- **Steps:** `0d8fb43b27bc77bd` → `5a64e98f5aacf062`

### Chain `cc1282af29655bbe` — Path traversal discloses hardcoded third-party API key
- **Severity:** HIGH — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`
- **Steps:** `11cf639277f83687` → `950da6df3a569e17`

No PoC pages were generated for either chain (`poc_generated: false` for both).

## 4. Positive controls observed

Positive controls observed this run:

- **Parameterised account lookup** — `GET /account` binds `username` as a genuine SQL
  parameter. (`app/routes.py:52`)
- **Parameterised writes and lookups in auth.py** — `register()`/`login()` bind parameters
  rather than building SQL by hand. (`app/auth.py:34-37`, `app/auth.py:54-56`)

## 5. Audit trail appendix — findings considered and rejected

Two candidates were considered and rejected this run:

- **`36006fa58790a5c1`** — Hardcoded credential in config module (`app/config.py:15`) — rejected
  at s5, `reason_code: DUPLICATE_OF` `950da6df3a569e17`. Same defect as the ACME_PAYMENTS_API_KEY
  hardcoded-credential finding: the obvious-things checklist sweep's repo-wide grep for
  `api[_-]?key` independently flagged `config.py:15`, citing the module generically rather than
  the specific constant name the chunk-1 deep-dive had already cited for the same line. Collapsed
  per s5's same-file/same-vuln-class dedup rule; the sweep's citation survives only as this
  audit-trail entry.

- **`936d87d7a0def029`** — Possible SQL injection in account lookup (`app/routes.py:48`) —
  rejected at s6, `reason_code: FALSE_POSITIVE` (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`).
  `get_account()` at `routes.py:41-61` looks structurally identical to the confirmed injection in
  `search()` — same file, same `users` table, same unauthenticated entry point, same sqlite3
  `.execute()` sink — and was drafted as a candidate for that reason. Re-opening the file at s6
  confirmed the query at `routes.py:52-54` binds `username` as a genuine parameter
  (`'WHERE username = ?'`, `(username,)`) with no string formatting applied to it anywhere before
  the bind call; sqlite3's DB-API parameter substitution fully neutralises the input. No variant
  payload (quotes, UNION keywords, comment sequences) changes the query structure, since the
  value is never concatenated into the SQL text.

## 6. Coverage

Lenses gated off this run:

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

**Chunking note.** This run planned and completed 4 hypothesis-driven chunks (one hypothesis per
suspected defect). No chunks were dropped and no files were skipped.

## 7. Since last run

This is the first recorded run for this repository — `run.prior_runs` is empty, so there is no
prior known-confirmed set to compare against. All 4 findings are `status: new`.

## 8. Closing note

These are LLM-generated triage candidates requiring human review, not confirmed vulnerabilities;
the call-graph/reachability reasoning behind them is a best-effort textual read, not a compiled
one, and can miss dynamic dispatch, reflection, and framework routing.
