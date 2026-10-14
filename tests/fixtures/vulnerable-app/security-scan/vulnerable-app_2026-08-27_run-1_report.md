# Security Scan Report — vulnerable-app

**Target:** `/home/dev/security-scan-skill/tests/fixtures/vulnerable-app`
**Date:** 2026-08-27
**Files scanned:** 5 (python, flask, sqlite3)
**Run:** 1 (mode: additive; 0 prior run(s))

## 1. Executive summary

| Severity | Count |
|---|---|
| Critical | 0 |
| High | 2 |
| Medium | 2 |
| Low | 0 |
| Informational | 0 |
| **Total findings** | **4** |

4 finding(s): 0 critical, 2 high, 2 medium, 0 low; 2 exploit chain(s); 2 candidate(s) rejected and listed in the audit trail.

## 2. Findings

### High severity

#### [HIGH] Unauthenticated SQL injection in username search
- **id:** `0d8fb43b27bc77bd`
- **CWE:** CWE-89
- **Location:** `app/routes.py:27-32` (source `app/routes.py:27`, sink `app/routes.py:31`)
- **CVSS:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`
- **Confidence:** 0.95 — Traced request.args['q'] directly into an f-string that builds the SQL text executed by conn.execute() with no parameterisation, allow-list, or escaping anywhere on the path; confirmed no other middleware sits in front of this route.

**Impact.** Any unauthenticated caller can alter the SQL executed against the users table. Because the query already selects id, username, and email, an attacker can UNION in the password_hash column and dump every stored credential hash in one request, which independently chains with the weak MD5 hashing in app/auth.py into full credential compromise (see chain 0725a1daa36abbcb).

**Exploit scenario.** Send GET /search?q=x' UNION SELECT username, password_hash, NULL FROM users-- to close the LIKE clause and append a UNION SELECT that returns every username and password_hash in place of the intended id/username/email columns.

**Preconditions:**
- Endpoint is reachable without authentication

**Recommendation.** Replace the f-string at app/routes.py:31 with a parameterised query, e.g. conn.execute("SELECT id, username, email FROM users WHERE username LIKE ?", (f"%{query}%",)), mirroring the binding already used correctly in get_account() at routes.py:52-54.

```
sql = f"SELECT id, username, email FROM users WHERE username LIKE '%{query}%'"
        rows = conn.execute(sql).fetchall()
```

---

#### [HIGH] Unauthenticated path traversal in file download
- **id:** `11cf639277f83687`
- **CWE:** CWE-22
- **Location:** `app/files.py:18-27` (source `app/files.py:18`, sink `app/files.py:22`)
- **CVSS:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`
- **Confidence:** 0.95 — Traced request.args['file'] directly into os.path.join(UPLOAD_DIR, filename) with no realpath/containment check before send_file(); confirmed no auth decorator or path-sanitising helper exists anywhere in the file or its imports.

**Impact.** An unauthenticated caller can read any file the server process has permission to read, not just files placed in UPLOAD_DIR -- including the application's own source, which discloses the hardcoded third-party API key in app/config.py (see chain cc1282af29655bbe), or arbitrary OS files such as /etc/passwd.

**Exploit scenario.** Send GET /download?file=../../app/config.py so os.path.join(UPLOAD_DIR, '../../app/config.py') resolves back to the application's own app/config.py, returning its full source -- including the hardcoded ACME_PAYMENTS_API_KEY -- in the HTTP response body.

**Preconditions:**
- Endpoint is reachable without authentication

**Recommendation.** After building path at files.py:22, resolve it with os.path.realpath and reject the request (400/403) unless os.path.commonpath([realpath, os.path.realpath(UPLOAD_DIR)]) == os.path.realpath(UPLOAD_DIR); additionally reject any filename containing a path separator via werkzeug.utils.secure_filename() before the join.

```
filename = request.args.get("file")
    if not filename:
        abort(400)

    path = os.path.join(UPLOAD_DIR, filename)

    if not os.path.isfile(path):
        abort(404)

    return send_file(path)
```

### Medium severity

#### [MEDIUM] Hardcoded third-party API key in source
- **id:** `950da6df3a569e17`
- **CWE:** CWE-798
- **Location:** `app/config.py:15` (source `app/config.py:15`, sink `app/config.py:15`)
- **CVSS:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N`
- **Confidence:** 0.9 — The literal key value is read directly from source at config.py:15 and is actively used to build an Authorization header in routes.py, not a documented placeholder, test-mode key, or unresolved template token.

**Impact.** Anyone with read access to the repository, its history, or a build artifact containing this source can extract and reuse this credential against Acme's live search-analytics reporting API, independent of any control on the running application itself.

**Exploit scenario.** Clone the repository (or inspect a leaked build artifact) and read the literal string at app/config.py:15; use it directly as a Bearer token against Acme's API.

**Preconditions:**
- Attacker has read access to the repository, its git history, or a build artifact containing this source
- The key has not been rotated since exposure

**Recommendation.** Remove the literal value at app/config.py:15, load ACME_PAYMENTS_API_KEY from an environment variable or secrets manager the same way SECRET_KEY already is on the line above it, and rotate the exposed key from the Acme dashboard.

```
ACME_PAYMENTS_API_KEY = "acme_live_4f9c2b8e1a6d4f0b9c3e7a2d5f8b1c4e9f2b8e1a"
```

---

#### [MEDIUM] Passwords stored with unsalted MD5
- **id:** `5a64e98f5aacf062`
- **CWE:** CWE-327
- **Location:** `app/auth.py:12-18` (source `app/auth.py:26`, sink `app/auth.py:18`)
- **CVSS:** `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N`
- **Confidence:** 0.9 — _hash_password is the sole password-hashing path for both /register and /login, confirmed by reading both call sites; it calls hashlib.md5 directly with no salt and no key-stretching.
- **Also seen at:** `app/auth.py:30`, `app/auth.py:60`

**Impact.** If the users table is ever read by any means -- including the SQL injection in app/routes.py (see chain 0725a1daa36abbcb), a database backup, or an insider -- every stored password is crackable in bulk within hours on commodity hardware, rather than being infeasible to recover the way a modern salted KDF would make it.

**Exploit scenario.** Obtain the users table contents (e.g. via the /search SQL injection above), then run the dumped password_hash values through an off-the-shelf MD5 rainbow-table lookup or GPU cracker (hashcat -m 0) to recover the original plaintext passwords in bulk.

**Preconditions:**
- Attacker must first obtain the stored password_hash values through some other channel (e.g. the SQL injection above, a backup leak, or insider access)

**Recommendation.** Replace hashlib.md5 at app/auth.py:18 with a salted, slow KDF such as bcrypt (via passlib or bcrypt) or Argon2, and re-hash existing users' passwords on their next successful login.

```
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
- **PoC page:** none generated

An unauthenticated attacker sends GET /search?q=x' UNION SELECT username, password_hash, NULL FROM users-- (finding 0d8fb43b27bc77bd), which returns every username and MD5 password hash stored in the database. Because those hashes were produced by unsalted hashlib.md5() (finding 5a64e98f5aacf062) instead of a slow, salted KDF, the attacker cracks them in bulk with a commodity GPU or a rainbow-table lookup, recovering the original plaintext passwords for every account and authenticating as any of those users via POST /login. No control on this path would need to fail more than once: neither step requires authentication, and both are reachable from a single unauthenticated client.

### Chain `cc1282af29655bbe` — Path traversal discloses hardcoded third-party API key
- **Severity:** HIGH — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`
- **Steps:** `11cf639277f83687` → `950da6df3a569e17`
- **PoC page:** none generated

An unauthenticated attacker sends GET /download?file=../../app/config.py (finding 11cf639277f83687); because os.path.join(UPLOAD_DIR, filename) never checks that the resolved path stays inside UPLOAD_DIR, this resolves back to the application's own app/config.py and returns its full source in the response body, including the hardcoded ACME_PAYMENTS_API_KEY literal (finding 950da6df3a569e17) that would otherwise have required separate read access to the repository itself. The traversal turns a precondition finding 950da6df3a569e17 lists on its own (repository read access) into something achievable with a single unauthenticated HTTP request.

## 4. Positive controls observed

- **Parameterised account lookup** — GET /account binds the username query parameter as a genuine SQL parameter ("WHERE username = ?", (username,)) rather than interpolating it, correctly resisting the same injection technique that succeeds against the adjacent /search route. (`app/routes.py:52`)
- **Parameterised writes and lookups in auth.py** — Both the INSERT in register() and the SELECT in login() bind username/password_hash as parameters rather than building SQL strings by hand, so the weak-hashing defect in this file is not compounded by a second, independent injection point. (`app/auth.py:34-37`, `app/auth.py:54-56`)

## 5. Audit trail appendix — findings considered and rejected

- **`36006fa58790a5c1`** — Hardcoded credential in config module (`app/config.py:15`) — rejected at s5, `reason_code: DUPLICATE_OF` of `950da6df3a569e17`. Same defect as the ACME_PAYMENTS_API_KEY hardcoded-credential finding (950da6df3a569e17): the obvious-things checklist sweep's repo-wide grep for api[_-]?key independently flagged config.py:15, citing the module generically rather than the specific constant name the chunk-1 deep-dive had already cited for the same line. Collapsed per s5's same-file/same-vuln-class dedup rule; the sweep's citation survives only as this audit-trail entry.

- **`936d87d7a0def029`** — Possible SQL injection in account lookup (`app/routes.py:48`) — rejected at s6, `reason_code: FALSE_POSITIVE` (scored `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`). get_account() at routes.py:41-61 looks structurally identical to the confirmed injection in search() -- same file, same users table, same unauthenticated entry point, same sqlite3 .execute() sink -- and was drafted as a candidate for that reason. Re-opening the file at s6 confirms the query at routes.py:52-54 binds username as a genuine parameter ('WHERE username = ?', (username,)) with no string formatting applied to it anywhere before the bind call; sqlite3's DB-API parameter substitution fully neutralises the input. No variant payload (quotes, UNION keywords, comment sequences) changes the query structure, since the value is never concatenated into the SQL text.

## 6. Coverage

- **Chunks:** 4/4 planned chunks completed
- **Files:** 5/5 files in scope examined
- **Lenses run:** `logic-bug`, `access-control`, `feature-abuse`, `obvious-things`, `crypto`
- **Fact-verification (s10):** 4 checked · 0 skipped (unchanged)

Lenses skipped (8):

| Lens | Reason |
|---|---|
| `wildcard` | 5 files in scope, below the 50-file gate threshold |
| `deserialization` | no deserializer API (pickle/yaml.load/XMLDecoder/etc.) used; request.get_json() is standard JSON parsing, not in scope for this lens |
| `batch-etl` | no CLI/batch/scheduler entry point or COBOL/JCL; the only file I/O is behind an interactive HTTP route |
| `iac` | no Terraform/Docker/K8s/CI config files present in this fixture |
| `ai-llm` | no LLM/agent/MCP SDK code in this fixture |
| `client-side` | no SPA/extension/webview/browser code in this fixture; JSON API only |
| `web-protocol-auth` | app implements no session/JWT/OAuth/SAML logic of its own to contain a defect; authentication is simply absent, already captured by the deep-dive findings rather than a divergent-parsing or defective-verification bug |
| `memory-safety` | pure Python, no native/unsafe memory code |

**Truncation notes.** No truncation this run.

## 7. Since last run

Mode: additive. Prior runs: none (first recorded run).

- **New:** `0d8fb43b27bc77bd` (first seen run 1), `11cf639277f83687` (first seen run 1), `950da6df3a569e17` (first seen run 1), `5a64e98f5aacf062` (first seen run 1)
- **Carried:** none
- **Regressed:** none
- **No longer detected:** No prior-run findings are absent this run.

## 8. Closing note

These are LLM-generated triage candidates requiring human review, not confirmed vulnerabilities. The call-graph and reachability reasoning behind them is a best-effort textual read, not a compiled one, and can miss dynamic dispatch, reflection, and framework routing.
