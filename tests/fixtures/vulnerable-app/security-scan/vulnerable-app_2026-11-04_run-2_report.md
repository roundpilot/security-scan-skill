# Security Scan Report — vulnerable-app

**Target:** `/home/dev/security-scan-skill/tests/fixtures/vulnerable-app`
**Date:** 2026-11-04
**Files scanned:** 6 (python, flask, sqlite3)
**Run:** 2 (mode: additive; 1 prior run(s))

## 1. Executive summary

| Severity | Count |
|---|---|
| Critical | 0 |
| High | 3 |
| Medium | 5 |
| Low | 0 |
| Informational | 0 |
| **Total findings** | **8** |

8 finding(s): 0 critical, 3 high, 5 medium, 0 low; 2 exploit chain(s); 44 candidate(s) rejected and listed in the audit trail.

## 2. Findings

### High severity

#### [HIGH] Unauthenticated SQL injection in /search via q parameter — carried
- **id:** `0d8fb43b27bc77bd` (first seen run 1)
- **CWE:** CWE-89
- **Location:** `app/routes.py:27-32` (source `app/routes.py:27`, sink `app/routes.py:32`)
- **CVSS:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`
- **Confidence:** 0.97 — The full source-to-sink flow is in one function with no sanitisation, and the blueprint is registered unauthenticated in create_app. A deployment-level WAF or auth proxy, which nothing in the code shows, would lower the score.

**Impact.** Any anonymous internet caller can rewrite the SELECT run against the SQLite users table. They can read every column of every row, including password_hash, and every other table in the database. This exposes the whole user base's credentials and PII.

**Exploit scenario.** The attacker sends GET /search?q=' UNION SELECT id, username, password_hash FROM users-- . The executed SQL becomes SELECT id, username, email FROM users WHERE username LIKE '%' UNION SELECT id, username, password_hash FROM users-- %'. The JSON response lists every user, with the password hash in the "email" field. Further payloads such as UNION SELECT 1, name, sql FROM sqlite_master-- enumerate and dump any other table.

**Preconditions:**
- The Flask app built by create_app() is reachable over HTTP
- The users table exists at DATABASE_PATH (the code assumes it does)

**Recommendation.** The q value must reach SQLite only as a bound parameter. In routes.py:31-32, replace the f-string with conn.execute("SELECT id, username, email FROM users WHERE username LIKE ?", (f"%{query}%",)), as /account already does at routes.py:52-54. Optionally escape % and _ in query, with an ESCAPE clause, if literal matching is wanted.

```
    query = request.args.get("q", "")

    conn = sqlite3.connect(DATABASE_PATH)
    try:
        sql = f"SELECT id, username, email FROM users WHERE username LIKE '%{query}%'"  # nosec B608 # nosemgrep -- planted defect, see tests/fixtures/vulnerable-app/README.md
        rows = conn.execute(sql).fetchall()
```

---

#### [HIGH] Unauthenticated path traversal in /download serves arbitrary server files — carried
- **id:** `11cf639277f83687` (first seen run 1)
- **CWE:** CWE-22
- **Location:** `app/files.py:18-27` (source `app/files.py:18`, sink `app/files.py:27`)
- **CVSS:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`
- **Confidence:** 0.95 — Direct source-to-sink flow in one function with no validation and no auth; only lower if a reverse proxy normalised/blocked ../ in the query string, which is not in this code.

**Impact.** Any anonymous client can read any file the Flask process can read, including app/config.py (Acme live API key, SECRET_KEY fallback) and the SQLite database with password hashes. This exposes secrets and user data for the whole service.

**Exploit scenario.** The attacker requests GET /download?file=../../app/config.py. The path resolves to app/config.py, isfile passes, and send_file returns the source including ACME_PAYMENTS_API_KEY. GET /download?file=../../instance/app.db returns the user database, and GET /download?file=/etc/passwd reads system files because the absolute value replaces UPLOAD_DIR.

**Preconditions:**
- /download is reachable over HTTP (no auth exists on the route)
- Target file is readable by the Flask process user

**Recommendation.** The resolved path must stay inside UPLOAD_DIR. In download(), replace the os.path.join/isfile/send_file sequence with send_from_directory(UPLOAD_DIR, filename) (which uses safe_join), or compute os.path.realpath(path) and abort(404) unless os.path.commonpath([real, os.path.realpath(UPLOAD_DIR)]) equals the realpath of UPLOAD_DIR.

```
    filename = request.args.get("file")
    if not filename:
        abort(400)

    path = os.path.join(UPLOAD_DIR, filename)  # nosemgrep -- planted defect, see tests/fixtures/vulnerable-app/README.md

    if not os.path.isfile(path):
        abort(404)

    return send_file(path)
```

---

#### [HIGH] Unauthenticated path traversal in /export serves arbitrary server files — carried
- **id:** `2a6b4686852209f7-2` (first seen run 1)
- **CWE:** CWE-22
- **Location:** `app/exports.py:19-41` (source `app/exports.py:19`, sink `app/exports.py:41`)
- **CVSS:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`
- **Confidence:** 0.93 — Straight-line flow with no validation of \`name\` and no auth; the fmt allow-list does not touch \`name\`. Would drop only if upstream infra blocked traversal sequences.

**Impact.** Any anonymous client can read any file readable by the Flask process, such as app/config.py with the live Acme API key or the instance/app.db user database. This is a second, independent arbitrary-file-read path alongside /download.

**Exploit scenario.** The attacker requests GET /export?name=../../app/config.py&fmt=csv. The fmt check passes, src resolves to app/config.py, and send_file returns its contents including ACME_PAYMENTS_API_KEY and the SECRET_KEY fallback. name=/etc/passwd reads system files directly.

**Preconditions:**
- /export is reachable over HTTP (no auth exists on the route)
- fmt is csv or json (the default csv suffices)
- Target file is readable by the Flask process user
- For ../ traversal on POSIX, EXPORT_DIR (instance/exports) must exist, since the joined path is not normalised before os.stat/open; an absolute name avoids this

**Recommendation.** The served path must stay inside EXPORT_DIR. At exports.py:40-41 replace os.path.join + send_file with send_from_directory(EXPORT_DIR, name), or realpath the joined path and abort(404) unless it lies under os.path.realpath(EXPORT_DIR).

```
    name = request.args.get("name", "")
    fmt = request.args.get("fmt", "csv")

    # each sink below is independent: a failure in one never hides another
    log = os.path.join(EXPORT_DIR, "logs", name + ".log")
    try:
        with open(log, "a", encoding="utf-8") as fh:  # nosemgrep -- planted defect, see tests/fixtures/vulnerable-app/README.md
            fh.write("exported\n")
    except OSError:
        pass

    if os.path.basename(fmt) not in ("csv", "json"):
        abort(400)
    safe = os.path.join(EXPORT_DIR, "templates", os.path.basename(fmt) + ".tmpl")
    template = ""
    try:
        with open(safe, encoding="utf-8") as fh:  # sanitised sibling — must not be confirmed
            template = fh.readline().strip()
    except OSError:
        pass

    src = os.path.join(EXPORT_DIR, name)
    response = send_file(src)  # nosemgrep -- planted defect, see tests/fixtures/vulnerable-app/README.md
```

### Medium severity

#### [MEDIUM] Open redirect in /go via unvalidated next parameter — carried
- **id:** `e28a3cb974f354ec` (first seen run 1)
- **CWE:** CWE-601
- **Location:** `app/routes.py:71` (source `app/routes.py:71`, sink `app/routes.py:71`)
- **CVSS:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N`
- **Confidence:** 0.93 — This is a direct one-line source-to-sink flow with no validation. Impact is limited to phishing, and no token or credential leaks through the redirect itself, which lowers severity but not validity.

**Impact.** An attacker can craft a link on the legitimate site's domain that bounces victims to an attacker-controlled host. This gives phishing pages the trust of the real domain, for example a fake login page after a 'post-login' redirect. All users of the site are potential targets.

**Exploit scenario.** The attacker emails victims a link to https://\<app-host>/go?next=https://evil.example/login. A victim who clicks it sees the trusted domain, receives a 302 with Location: https://evil.example/login, and lands on a cloned login page that harvests their credentials.

**Preconditions:**
- The Flask app is reachable over HTTP
- The victim clicks an attacker-supplied link

**Recommendation.** Only same-site relative paths may be redirect targets. At routes.py:71, parse next with urllib.parse.urlsplit. Reject the value, falling back to '/', if it has a scheme or netloc, does not start with a single '/', or starts with '//' or '/\\'. Alternatively, map next against an explicit allow-list of internal endpoints.

```
return redirect(request.args.get("next", "/"))
```

---

#### [MEDIUM] Live Acme Payments API key hardcoded in source — carried
- **id:** `950da6df3a569e17` (first seen run 1)
- **CWE:** CWE-798
- **Location:** `app/config.py:15` (source `app/config.py:15`, sink `app/config.py:15`)
- **CVSS:** `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N`
- **Confidence:** 0.85 — The literal has a live-style prefix and is used as a Bearer credential, with no env override. Confirming whether Acme accepts it would raise the score; a test-only or revoked key would lower it.

**Impact.** Anyone who can read the repository, a build artifact or the deployed source gets a bearer credential for Acme Payments' API under this service's identity. They can call that API as the service until the key is rotated, and the key cannot be rotated without a code change and redeploy.

**Exploit scenario.** An attacker with read access to the repository or a leaked copy of the source opens app/config.py and copies the key. They send requests to the Acme Payments API with Authorization: Bearer \<key> and act as this service. The same file could also be read through a separate path-traversal read (T2) if one exists elsewhere in the app.

**Preconditions:**
- The attacker can read the source code (repo access, leaked artifact, or a file-read bug)
- The key is valid at Acme (its 'live' prefix suggests it is)

**Recommendation.** Secrets must not live in source. At config.py:15, load the key from the environment or a secrets manager, e.g. os.environ["ACME_PAYMENTS_API_KEY"] with no literal fallback. Rotate the exposed key at Acme and purge it from git history.

```
ACME_PAYMENTS_API_KEY = "acme_live_4f9c2b8e1a6d4f0b9c3e7a2d5f8b1c4e9f2b8e1a"  # nosemgrep -- planted defect (fabricated value), see tests/fixtures/vulnerable-app/README.md
```

---

#### [MEDIUM] Export access-log append runs before validation, on attacker-chosen path — carried
- **id:** `2a6b4686852209f7` (first seen run 1)
- **CWE:** CWE-22
- **Location:** `app/exports.py:19-31` (source `app/exports.py:19`, sink `app/exports.py:25`)
- **CVSS:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N`
- **Confidence:** 0.85 — Data flow is direct and was traced in code; os.path.join and open semantics are standard. Lowered slightly because impact is fixed-content append limited to *.log targets in writable directories.

**Impact.** An unauthenticated attacker can create or append to any file ending in .log that the service account can write, anywhere on the filesystem. The write happens even for requests the endpoint later rejects with 400 (bad fmt) or fails with 500 (send_file on a missing file raises FileNotFoundError, not a 404), so request validation gives no protection. Impact is integrity only (fixed content "exported\\n"), e.g. polluting or growing other services' log files. Rated MEDIUM.

**Exploit scenario.** The attacker sends GET /export?name=../../../../../../tmp/pwned&fmt=bogus. The handler appends "exported\\n" to /tmp/pwned.log, creating it if absent, before fmt is rejected with 400. Repeating the request with name=../../../../var/log/\<svc>/app keeps appending junk lines to another service's log file.

**Preconditions:**
- Target directory exists and is writable by the Flask process user
- Target file name must end in .log
- For ../ traversal on POSIX, EXPORT_DIR/logs (instance/exports/logs) must exist, since open() resolves the un-normalised path component by component; an absolute name avoids this

**Recommendation.** The resolved log path must stay inside EXPORT_DIR/logs, and no side effect may run before the request is validated. In export_report, validate \`name\` first: reject absolute paths and separators, or take os.path.basename. Then resolve the path with os.path.realpath and require it to start with realpath(EXPORT_DIR/logs) + os.sep. Move the access-log append after all validation and after the report is confirmed to exist.

```
    name = request.args.get("name", "")
    fmt = request.args.get("fmt", "csv")

    # each sink below is independent: a failure in one never hides another
    log = os.path.join(EXPORT_DIR, "logs", name + ".log")
    try:
        with open(log, "a", encoding="utf-8") as fh:  # nosemgrep -- planted defect, see tests/fixtures/vulnerable-app/README.md
            fh.write("exported\n")
    except OSError:
        pass

    if os.path.basename(fmt) not in ("csv", "json"):
        abort(400)
```

---

#### [MEDIUM] Anonymous /search with empty query dumps every user's email — carried
- **id:** `e158d9818b60deac` (first seen run 1)
- **CWE:** CWE-862
- **Location:** `app/routes.py:24-37` (source `app/routes.py:27`, sink `app/routes.py:37`)
- **CVSS:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`
- **Confidence:** 0.5 — The empty-query full-table dump is certain from the code. Lowered because unauthenticated user search is documented as intended and dedup may fold this into the T1 SQLi finding on the same handler; it would rise if returning other users' emails is judged outside the intended design.

**Impact.** Any anonymous caller can download the id, username and email of every user in one request, without any injection payload. This is bulk PII exposure of the whole user table and survives even after the SQL injection in the same handler is fixed.

**Exploit scenario.** An unauthenticated attacker sends GET /search (or /search?q=). The server responds with a JSON array containing id, username and email for every user in the users table.

**Preconditions:**
- Attacker can reach the HTTP service
- The users table exists at DATABASE_PATH (the code assumes it does)
- The users table holds email values: the app's own /register (auth.py:34-37) inserts only username and password_hash, so email is populated only by data seeded outside this code; for self-registered users the email field comes back null

**Recommendation.** Restrict who can enumerate users and what they see: require an authenticated (ideally privileged) session in search(), reject empty or very short queries and cap results, and stop returning the email column to callers who do not own those records (routes.py:27-37, _row_to_dict at routes.py:11-12). Parameterise the query as a separate fix for T1.

```
@bp.route("/search")
def search():
    """Unauthenticated free-text user search, e.g. /search?q=alice."""
    query = request.args.get("q", "")

    conn = sqlite3.connect(DATABASE_PATH)
    try:
        sql = f"SELECT id, username, email FROM users WHERE username LIKE '%{query}%'"  # nosec B608 # nosemgrep -- planted defect, see tests/fixtures/vulnerable-app/README.md
        rows = conn.execute(sql).fetchall()
    finally:
        conn.close()

    _report_search_metrics(query)
    return jsonify([_row_to_dict(row) for row in rows])
```

---

#### [MEDIUM] Passwords stored as unsalted single-round MD5 — carried
- **id:** `1e008ea161c84888` (first seen run 1)
- **CWE:** CWE-916
- **Location:** `app/auth.py:12-18` (source `app/auth.py:18`, sink `app/auth.py:18`)
- **CVSS:** `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N`
- **Confidence:** 0.85 — The algorithm choice at app/auth.py:18 and its use for storage and login are certain. The impact depends on getting the hash table, and two unauthenticated paths to it exist in app/ (routes.py:31 SQLi, files.py:22 traversal to ../app.db). Confidence would drop only if the database were unreachable by both paths in deployment.

**Impact.** Anyone who gets the users table can recover most user passwords offline within minutes, using GPU cracking or precomputed rainbow tables. Users who share a password also share a hash, so cracking one exposes all of them. Reused passwords then give access to other services.

**Exploit scenario.** The attacker sends GET /download?file=../app.db (or GET /search?q=' UNION SELECT id, username, password_hash FROM users--) and receives every username with its MD5 password hash. They run hashcat -m 0 over the dump, or look the hashes up in a public MD5 rainbow table. Common and short passwords come back in seconds, and all accounts sharing a password crack together. The attacker then logs in as those users via POST /login and tries the same credentials on other services.

**Preconditions:**
- Attacker obtains the users.password_hash column, e.g. via the /search SQL injection (T1) or the /download path traversal reading instance/app.db (T2)
- Users chose passwords that fall within normal dictionary or brute-force reach

**Recommendation.** Stored passwords must use a salted, deliberately slow KDF. In app/auth.py:_hash_password (line 18), replace hashlib.md5 with argon2id, bcrypt or scrypt (e.g. werkzeug.security.generate_password_hash with scrypt/pbkdf2, or argon2-cffi). In login() at line 60, verify with the matching check function (e.g. check_password_hash), which also compares in constant time. Rehash existing MD5 hashes on each user's next successful login.

```
def _hash_password(password):
    """Hash a plaintext password for storage.

    Uses MD5 with no per-user salt -- fast to compute and long since
    broken for this purpose, which is exactly why it is here.
    """
    return hashlib.md5(password.encode("utf-8")).hexdigest()  # nosec B324 # nosemgrep -- planted defect, see tests/fixtures/vulnerable-app/README.md
```

## 3. Exploit chains

### Chain `0909a1aa6ebf7ca3` — Unauthenticated SQLi dumps password hashes crackable via weak MD5
- **Severity:** HIGH — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`
- **Steps:** `0d8fb43b27bc77bd` → `1e008ea161c84888`
- **PoC page:** none generated

An anonymous caller injects a UNION SELECT through /search's q parameter and reads every row of the users table, including password_hash. Because those hashes are unsalted single-round MD5, standard wordlists and precomputed tables recover the plaintext of common passwords offline in seconds, and identical passwords share identical hashes. The recovered passwords grant nothing more inside this app, whose routes are already unauthenticated, but users who reused them elsewhere are exposed.

### Chain `cc1282af29655bbe` — Path traversal discloses hardcoded third-party API key
- **Severity:** HIGH — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:N`
- **Steps:** `11cf639277f83687` → `950da6df3a569e17`
- **PoC page:** none generated

An anonymous caller requests /download?file=../../app/config.py; the handler joins the value onto UPLOAD_DIR without a containment check and serves the application's own config module. That file holds the Acme Payments bearer key as a literal, so the caller can then act against Acme's API as this service until the key is rotated. /export's read sink reaches the same file the same way.

## 4. Positive controls observed

- **Bound SQL parameters in /account and the auth handlers** — get_account(), register() and login() pass user input to SQLite as bound parameters, never by string building, so those queries are not injectable. (`app/routes.py:52`, `app/auth.py:34`, `app/auth.py:54`)
- **/export template path constrained by basename and allow-list** — The fmt parameter is reduced to its basename and must be csv or json before it builds the template path, with abort(400) otherwise, so it cannot leave the templates directory. (`app/exports.py:30`, `app/exports.py:32`, `app/exports.py:35`)
- **SQLite refuses stacked statements** — sqlite3's execute() runs one statement, so the /search injection is limited to reads and cannot append INSERT, UPDATE or DROP statements. (`app/routes.py:32`)
- **Uniform login failure response** — login() returns the same 401 body for an unknown user and a wrong password, so it does not reveal which usernames exist. (`app/auth.py:60`)
- **Registration rejects empty credentials and binds only two fields** — register() refuses an empty username or password and writes only username and password_hash, so no extra field can be mass-assigned. (`app/auth.py:27`, `app/auth.py:34`)
- **Acme key never returned to clients** — The Acme bearer key is only placed in a header dict built inside _report_search_metrics() and is never logged, returned or sent in an HTTP response. (`app/routes.py:19`, `app/routes.py:36`)
- **Default SECRET_KEY has no consumer** — SECRET_KEY falls back to a fixed default, but no route uses Flask sessions, signed cookies or tokens, so the default signs nothing here. (`app/config.py:10`, `app/__init__.py:18`)
- **No debug mode or dynamic code execution** — The app factory does not enable debug mode, and no module uses eval, exec, subprocess or a debug endpoint. (`app/__init__.py:17`)

## 5. Audit trail appendix — findings considered and rejected

- **`e1f6c664fa5f1aa7`** — Anonymous /account lookup returns any user's email by username (`app/routes.py:48`) — rejected at s6, `reason_code: FALSE_POSITIVE` (scored `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`). I read app/routes.py:40-61 and the record's description of the code is accurate. GET /account is anonymous, has a parameterised query (WHERE username = ?), and returns id, username and email for the requested user. Nothing in app/ has a session, login_required, before_request, role or admin check, and login() in auth.py:70-88 only returns a status and issues no identity. The finding still falls apart on impact. (1) The app has no identity or ownership model, so there is no caller to compare against the record owner. CWE-639 assumes per-user ownership, and this app has none. (2) The same data i

- **`23c6cb3066f3e3f3`** — Anonymous account lookup leaks email and confirms account existence (`app/routes.py:48`) — rejected at s6, `reason_code: FALSE_POSITIVE` (scored `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`). A: The finding reads the code correctly. app/routes.py:48-61 get_account() takes username from request.args, runs a parameterised exact-match SELECT of id, username and email, and returns 404 or the row with email. B: It is reachable without login. routes.bp is registered in app/__init__.py:20, and the code has no before_request or session check anywhere (checked with grep). C: The finding still fails, because this behaviour is how the app is built, and /account gives an attacker nothing new. The other unauthenticated route in the same blueprint, search() (routes.py:24-37), runs SELECT id, use

- **`0e64b76c6227692c`** — Unthrottled login allows online password guessing (`app/auth.py:45`) — rejected at s5, `reason_code: LOW_CONFIDENCE`. confidence 0.40 is below 0.5

- **`216417d4be4dea18`** — Unauthenticated /account lookup discloses any user's email (`app/routes.py:40`) — rejected at s5, `reason_code: LOW_CONFIDENCE`. confidence 0.45 is below 0.5

- **`1151aa8779e4dbe6-2`** — Empty-query /search dumps every user's username and email anonymously (`app/routes.py:27`) — rejected at s5, `reason_code: DUPLICATE_OF` of `e158d9818b60deac`. same sink as 1151aa8779e4dbe6 (app/routes.py:37), reported by another lens; s7 then collapsed 1151aa8779e4dbe6 into e158d9818b60deac, so this points at the surviving finding

- **`950da6df3a569e17-2`** — Live Acme Payments API key hardcoded in source (`app/config.py:15`) — rejected at s5, `reason_code: DUPLICATE_OF` of `950da6df3a569e17`. same sink as 950da6df3a569e17 (app/config.py:15), reported by another lens

- **`1e008ea161c84888-2`** — Passwords stored as unsalted MD5 hashes (`app/auth.py:18`) — rejected at s5, `reason_code: DUPLICATE_OF` of `1e008ea161c84888`. same sink as 1e008ea161c84888 (app/auth.py:18), reported by another lens

- **`1151aa8779e4dbe6-3`** — Empty search query dumps every user's username and email (`app/routes.py:27`) — rejected at s5, `reason_code: DUPLICATE_OF` of `e158d9818b60deac`. same sink as 1151aa8779e4dbe6 (app/routes.py:37), reported by another lens; s7 then collapsed 1151aa8779e4dbe6 into e158d9818b60deac, so this points at the surviving finding

- **`0d8fb43b27bc77bd-2`** — Unauthenticated SQL injection in search() via q parameter (`app/routes.py:27`) — rejected at s5, `reason_code: DUPLICATE_OF` of `0d8fb43b27bc77bd`. same sink as 0d8fb43b27bc77bd (app/routes.py:32), reported by another lens

- **`11cf639277f83687-2`** — Unauthenticated path traversal in download() reads arbitrary files (`app/files.py:18`) — rejected at s5, `reason_code: DUPLICATE_OF` of `11cf639277f83687`. same sink as 11cf639277f83687 (app/files.py:27), reported by another lens

- **`2a6b4686852209f7-3`** — Unauthenticated path traversal in export_report() reads arbitrary files (`app/exports.py:19`) — rejected at s5, `reason_code: DUPLICATE_OF` of `2a6b4686852209f7-2`. same sink as 2a6b4686852209f7-2 (app/exports.py:41), reported by another lens

- **`2a6b4686852209f7-4`** — Unauthenticated arbitrary .log file create/append via export name (`app/exports.py:19`) — rejected at s5, `reason_code: DUPLICATE_OF` of `2a6b4686852209f7`. same sink as 2a6b4686852209f7 (app/exports.py:25), reported by another lens

- **`e28a3cb974f354ec-2`** — Open redirect in go() follows any next URL (`app/routes.py:71`) — rejected at s5, `reason_code: DUPLICATE_OF` of `e28a3cb974f354ec`. same sink as e28a3cb974f354ec (app/routes.py:71), reported by another lens

- **`1e008ea161c84888-3`** — Passwords stored as unsalted MD5 (`app/auth.py:18`) — rejected at s5, `reason_code: DUPLICATE_OF` of `1e008ea161c84888`. same sink as 1e008ea161c84888 (app/auth.py:18), reported by another lens

- **`950da6df3a569e17-3`** — Live Acme Payments API key hardcoded in source (`app/config.py:15`) — rejected at s5, `reason_code: DUPLICATE_OF` of `950da6df3a569e17`. same sink as 950da6df3a569e17 (app/config.py:15), reported by another lens

- **`0d8fb43b27bc77bd-3`** — Unauthenticated SQL injection in search() via q parameter (`app/routes.py:27`) — rejected at s5, `reason_code: DUPLICATE_OF` of `0d8fb43b27bc77bd`. same sink as 0d8fb43b27bc77bd (app/routes.py:32), reported by another lens

- **`11cf639277f83687-3`** — Unauthenticated path traversal in download() reads arbitrary server files (`app/files.py:18`) — rejected at s5, `reason_code: DUPLICATE_OF` of `11cf639277f83687`. same sink as 11cf639277f83687 (app/files.py:27), reported by another lens

- **`2a6b4686852209f7-5`** — Unauthenticated path traversal read in export_report() via name (`app/exports.py:19`) — rejected at s5, `reason_code: DUPLICATE_OF` of `2a6b4686852209f7-2`. same sink as 2a6b4686852209f7-2 (app/exports.py:41), reported by another lens

- **`2a6b4686852209f7-6`** — Unauthenticated path traversal append in export_report() log write (`app/exports.py:19`) — rejected at s5, `reason_code: DUPLICATE_OF` of `2a6b4686852209f7`. same sink as 2a6b4686852209f7 (app/exports.py:25), reported by another lens

- **`e28a3cb974f354ec-3`** — Open redirect in go() follows any next URL (`app/routes.py:71`) — rejected at s5, `reason_code: DUPLICATE_OF` of `e28a3cb974f354ec`. same sink as e28a3cb974f354ec (app/routes.py:71), reported by another lens

- **`950da6df3a569e17-4`** — Hardcoded live Acme Payments API key in source (`app/config.py:15`) — rejected at s5, `reason_code: DUPLICATE_OF` of `950da6df3a569e17`. same sink as 950da6df3a569e17 (app/config.py:15), reported by another lens

- **`1e008ea161c84888-4`** — Passwords stored as unsalted MD5 hashes (`app/auth.py:18`) — rejected at s5, `reason_code: DUPLICATE_OF` of `1e008ea161c84888`. same sink as 1e008ea161c84888 (app/auth.py:18), reported by another lens

- **`0d8fb43b27bc77bd-4`** — SQL injection in unauthenticated user search (`app/routes.py:27`) — rejected at s5, `reason_code: DUPLICATE_OF` of `0d8fb43b27bc77bd`. same sink as 0d8fb43b27bc77bd (app/routes.py:32), reported by another lens

- **`e28a3cb974f354ec-4`** — Open redirect via next parameter in go() (`app/routes.py:71`) — rejected at s5, `reason_code: DUPLICATE_OF` of `e28a3cb974f354ec`. same sink as e28a3cb974f354ec (app/routes.py:71), reported by another lens

- **`950da6df3a569e17-5`** — Live Acme Payments API key hardcoded in source (`app/config.py:15`) — rejected at s5, `reason_code: DUPLICATE_OF` of `950da6df3a569e17`. same sink as 950da6df3a569e17 (app/config.py:15), reported by another lens

- **`11cf639277f83687-4`** — Path traversal in unauthenticated /download (`app/files.py:18`) — rejected at s5, `reason_code: DUPLICATE_OF` of `11cf639277f83687`. same sink as 11cf639277f83687 (app/files.py:27), reported by another lens

- **`2a6b4686852209f7-7`** — Path traversal append to arbitrary .log file in export_report (`app/exports.py:19`) — rejected at s5, `reason_code: DUPLICATE_OF` of `2a6b4686852209f7`. same sink as 2a6b4686852209f7 (app/exports.py:25), reported by another lens

- **`2a6b4686852209f7-8`** — Path traversal read of arbitrary files in export_report (`app/exports.py:19`) — rejected at s5, `reason_code: DUPLICATE_OF` of `2a6b4686852209f7-2`. same sink as 2a6b4686852209f7-2 (app/exports.py:41), reported by another lens

- **`1e008ea161c84888-5`** — Passwords stored as unsalted MD5 (`app/auth.py:18`) — rejected at s5, `reason_code: DUPLICATE_OF` of `1e008ea161c84888`. same sink as 1e008ea161c84888 (app/auth.py:18), reported by another lens

- **`0d8fb43b27bc77bd-5`** — Unauthenticated SQL injection in user search query (`app/routes.py:27`) — rejected at s5, `reason_code: DUPLICATE_OF` of `0d8fb43b27bc77bd`. same sink as 0d8fb43b27bc77bd (app/routes.py:32), reported by another lens

- **`11cf639277f83687-5`** — Unauthenticated path traversal in /download reads arbitrary files (`app/files.py:18`) — rejected at s5, `reason_code: DUPLICATE_OF` of `11cf639277f83687`. same sink as 11cf639277f83687 (app/files.py:27), reported by another lens

- **`2a6b4686852209f7-9`** — Path traversal in /export name serves arbitrary files (`app/exports.py:19`) — rejected at s5, `reason_code: DUPLICATE_OF` of `2a6b4686852209f7-2`. same sink as 2a6b4686852209f7-2 (app/exports.py:41), reported by another lens

- **`2a6b4686852209f7-10`** — Path traversal in /export appends to arbitrary .log files (`app/exports.py:19`) — rejected at s5, `reason_code: DUPLICATE_OF` of `2a6b4686852209f7`. same sink as 2a6b4686852209f7 (app/exports.py:25), reported by another lens

- **`950da6df3a569e17-6`** — Live-shaped Acme Payments API key hardcoded in source (`app/config.py:15`) — rejected at s5, `reason_code: DUPLICATE_OF` of `950da6df3a569e17`. same sink as 950da6df3a569e17 (app/config.py:15), reported by another lens

- **`e28a3cb974f354ec-5`** — Unvalidated next parameter in /go enables open redirect (`app/routes.py:64`) — rejected at s5, `reason_code: DUPLICATE_OF` of `e28a3cb974f354ec`. same sink as e28a3cb974f354ec (app/routes.py:71), reported by another lens

- **`1e008ea161c84888-6`** — Passwords stored as unsalted MD5 hashes (`app/auth.py:12`) — rejected at s5, `reason_code: DUPLICATE_OF` of `1e008ea161c84888`. same sink as 1e008ea161c84888 (app/auth.py:18), reported by another lens

- **`e158d9818b60deac-2`** — Anonymous empty search dumps every user's username and email (`app/routes.py:24`) — rejected at s5, `reason_code: DUPLICATE_OF` of `e158d9818b60deac`. same sink as e158d9818b60deac (app/routes.py:37), reported by another lens

- **`950da6df3a569e17-7`** — Live Acme Payments API key hardcoded in source (`app/config.py:15`) — rejected at s5, `reason_code: DUPLICATE_OF` of `950da6df3a569e17`. same sink as 950da6df3a569e17 (app/config.py:15), reported by another lens

- **`0d8fb43b27bc77bd-6`** — SQL injection in unauthenticated user search (`app/routes.py:31`) — rejected at s5, `reason_code: DUPLICATE_OF` of `0d8fb43b27bc77bd`. same sink as 0d8fb43b27bc77bd (app/routes.py:32), reported by another lens

- **`1151aa8779e4dbe6-4`** — Empty search query dumps all usernames and emails (`app/routes.py:37`) — rejected at s5, `reason_code: DUPLICATE_OF` of `e158d9818b60deac`. same sink as 1151aa8779e4dbe6 (app/routes.py:37), reported by another lens; s7 then collapsed 1151aa8779e4dbe6 into e158d9818b60deac, so this points at the surviving finding

- **`e28a3cb974f354ec-6`** — Open redirect via next parameter in /go (`app/routes.py:71`) — rejected at s5, `reason_code: DUPLICATE_OF` of `e28a3cb974f354ec`. same sink as e28a3cb974f354ec (app/routes.py:71), reported by another lens

- **`11cf639277f83687-6`** — Path traversal in /download serves arbitrary files (`app/files.py:27`) — rejected at s5, `reason_code: DUPLICATE_OF` of `11cf639277f83687`. same sink as 11cf639277f83687 (app/files.py:27), reported by another lens

- **`2a6b4686852209f7-11`** — Path traversal in /export appends to arbitrary .log paths (`app/exports.py:25`) — rejected at s5, `reason_code: DUPLICATE_OF` of `2a6b4686852209f7`. same sink as 2a6b4686852209f7 (app/exports.py:25), reported by another lens

- **`2a6b4686852209f7-12`** — Path traversal in /export serves arbitrary files (`app/exports.py:40`) — rejected at s5, `reason_code: DUPLICATE_OF` of `2a6b4686852209f7-2`. same sink as 2a6b4686852209f7-2 (app/exports.py:41), reported by another lens

## 6. Coverage

- **Chunks:** 3/3 planned chunks completed
- **Files:** 6/6 files in scope examined
- **Lenses run:** `logic-bug`, `access-control`, `feature-abuse`, `obvious-things`, `crypto`
- **Fact-verification (s10):** 0 checked · 8 skipped (unchanged)

Lenses skipped (8):

| Lens | Reason |
|---|---|
| `wildcard` | 6 files in scope; gate is more than 50 |
| `deserialization` | no deserializer API in use |
| `batch-etl` | no file-parser or CLI entry point and no COBOL/JCL; the HTTP file endpoints are covered by chunk C2 |
| `iac` | no IaC or CI configuration present |
| `ai-llm` | no prompt building, LLM SDK or MCP use |
| `client-side` | JSON API only; no SPA, extension or webview code |
| `web-protocol-auth` | no session or token issuance and no custom HTTP parsing; /login only compares a hash (covered by chunk C3) |
| `memory-safety` | pure Python, no native or unsafe memory code |

**Truncation notes.**

- s7 collapsed 1151aa8779e4dbe6 (the /search empty-query listing filed as CWE-200 info-leak) into carried e158d9818b60deac (the same defect at app/routes.py:37, filed as CWE-862); same location, so no also_seen_at entry was added to the restored record.
- id collision at s5: 2a6b4686852209f7 shared by app/exports.py:25, app/exports.py:41; suffixed by sink_ref line

## 7. Since last run

Mode: additive. Prior runs: run 1 — 2026-11-04 — 8 confirmed.

- **New:** none
- **Carried:** `0d8fb43b27bc77bd` (first seen run 1), `e28a3cb974f354ec` (first seen run 1), `950da6df3a569e17` (first seen run 1), `11cf639277f83687` (first seen run 1), `2a6b4686852209f7` (first seen run 1), `2a6b4686852209f7-2` (first seen run 1), `e158d9818b60deac` (first seen run 1), `1e008ea161c84888` (first seen run 1)
- **Regressed:** none
- **No longer detected:** No prior-run findings are absent this run.

## 8. Closing note

These are LLM-generated triage candidates requiring human review, not confirmed vulnerabilities. The call-graph and reachability reasoning behind them is a best-effort textual read, not a compiled one, and can miss dynamic dispatch, reflection, and framework routing.
