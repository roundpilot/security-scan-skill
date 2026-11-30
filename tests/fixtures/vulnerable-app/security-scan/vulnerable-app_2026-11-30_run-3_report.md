# Security Scan Report — vulnerable-app

**Target:** `/home/dev/security-scan-skill/tests/fixtures/vulnerable-app`
**Date:** 2026-11-30
**Files scanned:** 9 (python, flask, sqlite3, posix-sh)
**Run:** 3 (mode: fresh; 2 prior run(s))

## 1. Executive summary

| Severity | Count |
|---|---|
| Critical | 0 |
| High | 4 |
| Medium | 5 |
| Low | 0 |
| Informational | 0 |
| **Total findings** | **9** |

9 finding(s): 0 critical, 4 high, 5 medium, 0 low; 2 exploit chain(s); 10 candidate(s) rejected and listed in the audit trail.

## 2. Findings

### High severity

#### [HIGH] Unauthenticated SQL injection through the /search q parameter
- **id:** `0d8fb43b27bc77bd`
- **CWE:** CWE-89
- **Location:** `app/routes.py:31-32` (source `app/routes.py:27`, sink `app/routes.py:32`)
- **CVSS:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:L`
- **Confidence:** 0.97 — The source-to-sink flow is direct and fully read, with no validation, no auth gate in the app and the results reflected. The score would drop only if a proxy or WSGI middleware outside the repository filtered q; the repository contains none. The nosec/nosemgrep pragmas on line 31 were ignored as evidence.

**Impact.** Any anonymous internet user can run arbitrary SELECT statements against the application's SQLite database and read every row of every table, including all users' emails and password hashes. Results are reflected straight into the JSON response, so extraction is immediate and needs no blind techniques. Stolen hashes enable offline cracking and account takeover.

**Exploit scenario.** The attacker sends GET /search?q=' UNION SELECT id, username, password_hash FROM users-- (URL-encoded). The executed SQL becomes SELECT id, username, email FROM users WHERE username LIKE '%' UNION SELECT id, username, password_hash FROM users-- %'. The JSON response lists every user, with the password hash in the email field. If the column names are unknown, q=' UNION SELECT 1, name, sql FROM sqlite_master-- first dumps the full schema.

**Preconditions:**
- The app is deployed and /search is reachable over the network
- The users table exists in the SQLite database at DATABASE_PATH

**Recommendation.** User input must never be concatenated into SQL. At routes.py:31-32, replace the f-string with a bound parameter, e.g. conn.execute("SELECT id, username, email FROM users WHERE username LIKE ?", (f"%{query}%",)), as get_account() already does at routes.py:52-54. If literal matching is wanted, escape % and _ in query and add an ESCAPE clause.

```
        sql = f"SELECT id, username, email FROM users WHERE username LIKE '%{query}%'"  # nosec B608 # nosemgrep -- planted defect, see tests/fixtures/vulnerable-app/README.md
        rows = conn.execute(sql).fetchall()
```

---

#### [HIGH] Unauthenticated /download serves any file via file parameter
- **id:** `11cf639277f83687`
- **CWE:** CWE-22
- **Location:** `app/files.py:22-27` (source `app/files.py:18`, sink `app/files.py:27`)
- **CVSS:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`
- **Confidence:** 0.95 — The full source-to-sink flow fits in 10 lines, with no auth and no containment check. The absolute-path payload works whatever the directory layout. The score would drop only if an unseen reverse proxy blocked the route.

**Impact.** Any anonymous internet user can read any file the Flask process can read. That includes the SQLite database holding the users table and unsalted MD5 password hashes (instance/app.db by default), and app/config.py, which holds the Acme API key and the default SECRET_KEY. No route in app/ reads Flask's session, so the SECRET_KEY gives no auth bypass in this app; the impact is bulk credential exposure.

**Exploit scenario.** GET /download?file=/etc/passwd returns /etc/passwd. GET /download?file=../app.db resolves to instance/app.db, the default DATABASE_PATH in app/config.py:19-21, and downloads the users table. GET /download?file=../../app/config.py returns the module that holds ACME_PAYMENTS_API_KEY and the SECRET_KEY fallback.

**Preconditions:**
- The app is reachable over the network; /download needs no authentication
- The target file is readable by the Flask process user
- On POSIX, relative ../ payloads need instance/uploads to exist (it does whenever the feature is in use); absolute-path payloads don't need it
- For ../app.db, VULNAPP_DB_PATH is unset (otherwise an absolute payload needs the overridden path)
- The SECRET_KEY read from config.py is the live key only when FLASK_SECRET_KEY is unset
- The /etc/passwd payload assumes a POSIX host

**Recommendation.** The resolved path must stay inside UPLOAD_DIR. In download(), replace lines 22-27 with \`return send_from_directory(UPLOAD_DIR, filename)\`, whose safe_join rejects absolute paths and \`..\`. Alternatively, compute real = os.path.realpath(os.path.join(UPLOAD_DIR, filename)) and abort(404) unless os.path.commonpath([real, os.path.realpath(UPLOAD_DIR)]) == os.path.realpath(UPLOAD_DIR) before calling send_file.

```
    path = os.path.join(UPLOAD_DIR, filename)  # nosemgrep -- planted defect, see tests/fixtures/vulnerable-app/README.md

    if not os.path.isfile(path):
        abort(404)

    return send_file(path)
```

---

#### [HIGH] Unauthenticated /export serves any file via name parameter
- **id:** `2a6b4686852209f7-2`
- **CWE:** CWE-22
- **Location:** `app/exports.py:40-41` (source `app/exports.py:19`, sink `app/exports.py:41`)
- **CVSS:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`
- **Confidence:** 0.93 — There is no auth or validation on \`name\`, and the only allow-list in the function covers fmt, which the attacker controls and can leave at its default. The score would drop only if a proxy-level control existed outside the repo.

**Impact.** Any anonymous internet user can download any file the Flask process can read through the report-export endpoint. That includes the SQLite users database, app/config.py with the Acme API key and the default SECRET_KEY, and system files. This is the same bulk credential exposure as /download, through a second, independent route.

**Exploit scenario.** GET /export?name=/etc/passwd returns /etc/passwd. GET /export?name=../app.db resolves to instance/app.db (the default DATABASE_PATH) and downloads the users table. GET /export?name=../../app/config.py returns the module that holds ACME_PAYMENTS_API_KEY and the SECRET_KEY fallback.

**Preconditions:**
- The app is reachable over the network; /export needs no authentication
- fmt is omitted or set to csv/json so that the check at line 30 passes
- The target file is readable by the Flask process user
- On POSIX, relative ../ payloads need instance/exports to exist; absolute-path payloads don't need it

**Recommendation.** The served path must stay inside EXPORT_DIR. In export_report(), replace lines 40-41 with \`response = send_from_directory(EXPORT_DIR, name)\`. Alternatively, before line 40, realpath the joined path and abort(404) unless os.path.commonpath with os.path.realpath(EXPORT_DIR) equals EXPORT_DIR's realpath. Validate \`name\` once, near line 19, so that the log path at line 23 is covered too.

```
    src = os.path.join(EXPORT_DIR, name)
    response = send_file(src)  # nosemgrep -- planted defect, see tests/fixtures/vulnerable-app/README.md
```

---

#### [HIGH] Hardcoded staging deploy-service bearer token committed in deploy script
- **id:** `96339b83e42a272b`
- **CWE:** CWE-798
- **Location:** `build/deploy.sh:6` (source `build/deploy.sh:6`, sink `build/deploy.sh:6`)
- **CVSS:** `CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:C/C:L/I:H/A:N`
- **Confidence:** 0.9 — The value is a 40-hex literal bearer token in a tracked file. It is used unconditionally in the Authorization header to the deploy upload API, and the same value is in both commits that touch the file. The score would drop if the token turned out to be revoked or never valid, which the code alone cannot show. It would rise with evidence that the service still accepts it.

**Impact.** Anyone who can read this repository, a clone of it or its git history gets the staging deploy service's bearer token. With it they can authenticate to the deploy upload API as the deploy pipeline and upload an archive of their own in place of the real app build. The token stays usable until it is rotated, whatever later edits are made to the file.

**Exploit scenario.** An attacker with read access to the repository, or to any clone, fork or leaked copy, reads build/deploy.sh line 6 and copies the bearer token. From a host that can reach deploy.acme.internal, they run \`curl -fsS -H "Authorization: Bearer \<token>" -T backdoored.tar.gz https://deploy.acme.internal/v1/upload\`. The deploy service accepts the upload as coming from the legitimate deploy identity, so the attacker's archive takes the place of the packaged staging app.

**Preconditions:**
- Read access to the repository or any copy of it, including git history (commits 707ff0c and c074209)
- Network reach to deploy.acme.internal (an internal hostname)
- The committed token has not been rotated or revoked

**Recommendation.** The deploy credential must never be stored in the repository. In build/deploy.sh line 6, replace the literal with a required value injected at run time from the CI secret store or the environment (for example \`DEPLOY_TOKEN="${DEPLOY_TOKEN:?}"\`). Pass the Authorization header to curl from a file or a --config file instead of argv, so the token does not show up in process listings. Revoke and rotate the committed token: it remains in git history at 707ff0c and c074209, so deleting the line is not enough.

```
DEPLOY_TOKEN="[REDACTED]"
```

### Medium severity

#### [MEDIUM] Open redirect through the unvalidated next parameter in /go
- **id:** `e28a3cb974f354ec`
- **CWE:** CWE-601
- **Location:** `app/routes.py:71` (source `app/routes.py:71`, sink `app/routes.py:71`)
- **CVSS:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N`
- **Confidence:** 0.92 — The flow is direct with no validation and the route is unauthenticated. Exploitation needs the victim to click, which is inherent to the class. The score is slightly below the SQLi because the impact depends on social engineering.

**Impact.** An attacker can craft a link on the application's own domain that sends any victim's browser to an attacker-controlled site. Because the link starts with the trusted host, it works well for credential phishing and slips past link filters that allow-list the domain.

**Exploit scenario.** The attacker sends victims a link to https://\<app-host>/go?next=https://evil.example/login, for example in an email that appears to come from the service. The app answers 302 with Location: https://evil.example/login, and the browser lands on the attacker's look-alike login page, where any credentials typed in are captured. next=//evil.example/login works the same way.

**Preconditions:**
- A victim clicks an attacker-crafted link to /go on the app's host
- The attacker hosts a convincing look-alike page

**Recommendation.** Redirect targets must stay on this site. At routes.py:71, parse next with urllib.parse.urlsplit and redirect only when scheme and netloc are empty and the path starts with a single "/" (reject "//" and backslashes). Otherwise redirect to "/" or to an internal endpoint via url_for.

```
    return redirect(request.args.get("next", "/"))  # nosemgrep -- planted defect, see tests/fixtures/vulnerable-app/README.md
```

---

#### [MEDIUM] Acme Payments bearer API key hardcoded in config.py
- **id:** `950da6df3a569e17`
- **CWE:** CWE-798
- **Location:** `app/config.py:15` (source `app/config.py:15`, sink `app/config.py:15`)
- **CVSS:** `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N`
- **Confidence:** 0.9 — The literal is plainly a bearer key, is tracked in git, and is used as an Authorization credential at routes.py:19. The score would drop if the key were confirmed fabricated or revoked; the same-line comment claims it is fabricated, but that cannot be verified from the source.

**Impact.** Anyone who can read the repository or its history (contributors, forks, CI systems, leaked clones) gets a bearer credential for Acme Payments' API and can call it as this service. Rotating the key requires a code change, and the value stays in git history after any later fix.

**Exploit scenario.** An attacker with read access to the repository opens app/config.py, copies the value at line 15, and sends it as the bearer token in the Authorization header of requests to Acme's API. The attacker impersonates this service for as long as the key stays valid.

**Preconditions:**
- Read access to the repository, a fork, or any copy of its history
- The key is still valid at Acme

**Recommendation.** Credentials must not live in source. At config.py:15, load the key with os.environ["ACME_PAYMENTS_API_KEY"] (no literal fallback) or from a secrets manager. Rotate the exposed key at Acme and purge it from git history.

```
ACME_PAYMENTS_API_KEY = "[REDACTED]"  # nosemgrep -- planted defect (fabricated value), see tests/fixtures/vulnerable-app/README.md
```

---

#### [MEDIUM] Unauthenticated /export appends to attacker-chosen .log file paths
- **id:** `2a6b4686852209f7`
- **CWE:** CWE-22
- **Location:** `app/exports.py:23-26` (source `app/exports.py:19`, sink `app/exports.py:25`)
- **CVSS:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N`
- **Confidence:** 0.85 — The write outside the intended directory is certain: no auth, no validation, and the write runs before any check. The score is held down because the forced .log suffix and the fixed 'exported' content limit the real impact to log integrity and file creation.

**Impact.** An anonymous user can create a file named \<anything>.log in any directory the Flask process can write to. They can also append the line 'exported' to any existing .log file there, outside EXPORT_DIR/logs. The impact is integrity only: the content is fixed and the .log suffix is always added. The result is forged or corrupted log files and attacker-placed files, not code execution.

**Exploit scenario.** GET /export?name=/tmp/pwned creates /tmp/pwned.log containing 'exported'. Repeating GET /export?name=\<absolute path of an existing log without its .log suffix> appends a forged 'exported' line to that file on every request, for any .log file the app user can write.

**Preconditions:**
- The app is reachable over the network; /export needs no authentication
- The target directory or file is writable by the Flask process user
- The target file name must end in .log (the suffix is forced), and the written content is fixed
- On POSIX, relative ../ payloads need instance/exports/logs to exist; absolute-path payloads don't need it

**Recommendation.** Writes must stay inside EXPORT_DIR/logs. Validate \`name\` before line 23, for example with werkzeug.security.safe_join(EXPORT_DIR, "logs", name + ".log") and abort(404) when it returns None, or with a realpath + os.path.commonpath check against EXPORT_DIR/logs. Do this before any file is opened.

```
    log = os.path.join(EXPORT_DIR, "logs", name + ".log")
    try:
        with open(log, "a", encoding="utf-8") as fh:  # nosemgrep -- planted defect, see tests/fixtures/vulnerable-app/README.md
            fh.write("exported\n")
```

---

#### [MEDIUM] Passwords stored as unsalted MD5 hashes
- **id:** `1e008ea161c84888`
- **CWE:** CWE-916
- **Location:** `app/auth.py:18` (source `app/auth.py:18`, sink `app/auth.py:18`)
- **CVSS:** `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N`
- **Confidence:** 0.85 — I read the hashing, storage and comparison code directly, and the unauthenticated /search SQL injection in app/routes.py:31-32 gives a concrete way to dump the hashes. It would drop only if the users table were proven unreachable by any route or backup. It would rise if users.password_hash were confirmed to be the column the UNION reads (app/config.py:17 states the table schema but does not prove it).

**Impact.** Every user's password is stored as a bare MD5 digest with no salt and no work factor. Anyone who gets the users table can recover most passwords within minutes on one GPU, and users who share a password also share a hash. The stored hashes can be pulled out without logging in through the /search SQL injection, so all registered users' passwords are exposed.

**Exploit scenario.** The attacker sends GET /search?q=x' UNION SELECT id, username, password_hash FROM users-- and gets every user's MD5 hash back in the "email" field of the JSON. They run the hashes through hashcat mode 0 (MD5) or a precomputed MD5 rainbow table. Because there is no salt, one table or wordlist pass cracks all users at once, at billions of guesses per second. Common and short passwords come back as plaintext within minutes. The attacker can then try those passwords against the same users on other services.

**Preconditions:**
- Attacker obtains the stored password_hash values, e.g. through the unauthenticated SQL injection at app/routes.py:31-32 (GET /search), or from a copy or backup of the SQLite database at DATABASE_PATH
- Users chose passwords that a dictionary or brute-force attack can find at MD5 speed

**Recommendation.** Stored passwords must use a salted, deliberately slow password KDF. In app/auth.py, replace \`_hash_password\` (lines 12-18) with werkzeug.security.generate_password_hash (scrypt or PBKDF2 with a random per-user salt; Werkzeug ships with Flask). In login (line 60), replace the \`!=\` digest comparison with werkzeug.security.check_password_hash, which also compares in constant time. Migrate existing MD5 rows by rehashing on the next successful login, or force a password reset.

```
    return hashlib.md5(password.encode("utf-8")).hexdigest()  # nosec B324 # nosemgrep -- planted defect, see tests/fixtures/vulnerable-app/README.md
```

---

#### [MEDIUM] Unauthenticated /search dumps every user's email address
- **id:** `e158d9818b60deac`
- **CWE:** CWE-862
- **Location:** `app/routes.py:24-37` (source `app/routes.py:27`, sink `app/routes.py:37`)
- **CVSS:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`
- **Confidence:** 0.8 — The whole path is traced: no auth hook exists in create_app, login sets no session, and an empty q matches all rows and returns their emails. The only doubt is design intent, since the docstring calls the search unauthenticated, but returning every user's email to anyone has privacy impact either way. No threat-model id covers missing authorization. It overlaps T1's asset, the users table, but not T1's mechanism.

**Impact.** Any anonymous internet caller can get the id and username of every user, and the email address of every row that stores one, in a single request. The app's own /register stores no email, so emails leak only for rows populated outside the app. Where emails are stored this is bulk PII exposure. It also gives an attacker a complete username list for credential stuffing against /login, and a contact list for phishing where emails exist.

**Exploit scenario.** The attacker sends GET /search with no \`q\` parameter, or with \`q=\`. The server runs \`SELECT id, username, email FROM users WHERE username LIKE '%%'\` and returns a JSON array that holds the id, username and email of every user. No credentials or prior steps are needed. The attacker then uses the list for phishing and password spraying.

**Preconditions:**
- The app is reachable from the attacker's network
- The users table holds at least one row with a non-null username
- Those rows hold email values set outside the app; /register (app/auth.py:34-37) stores no email

**Recommendation.** Only an authenticated, authorised caller should be able to read other users' contact details. Make /login (app/auth.py:63) set a server-side session identity. Gate search() (app/routes.py:24-37) on that session. Stop returning \`email\` from search results unless the caller is the record's owner or an admin, by trimming _row_to_dict at app/routes.py:12 for this route. Add a minimum query length and a LIMIT so an empty or one-character query cannot list the whole table.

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
- **Deploy upload keeps TLS verification and quotes the archive path** — build/deploy.sh uploads over https with no -k/--insecure, so the bearer token is not exposed to a network man-in-the-middle, and it passes the operator-supplied $ARCHIVE to curl only as the quoted operand of -T, so it cannot split into extra curl options. set -eu stops the script on an unset variable or a failed upload. (`build/deploy.sh:3`, `build/deploy.sh:5`, `build/deploy.sh:8`, `build/deploy.sh:9`)
- **Local .env kept out of git** — The fixture's .gitignore excludes .env and no commit has ever contained one, so local environment secrets never reach repository readers. The scan left the git-ignored working-tree copy unopened. (`.gitignore:1`)

## 5. Audit trail appendix — findings considered and rejected

- **`e1f6c664fa5f1aa7`** — /account returns any user's email by caller-chosen username (`app/routes.py:48`) — rejected at s6, `reason_code: FALSE_POSITIVE` (scored `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`). The app has no identity or authorization model, so CWE-639 has no per-user boundary to bypass; the route is documented as an unauthenticated exact-username lookup, and the same id, username and email are already anonymously exposed by /search, so the real issue is the app-wide missing-auth defect.

- **`950da6df3a569e17-2`** — Live Acme Payments API key hardcoded in config.py (`app/config.py:15`) — rejected at s5, `reason_code: DUPLICATE_OF` of `950da6df3a569e17`. same sink as 950da6df3a569e17 (app/config.py:15), reported by another lens

- **`e158d9818b60deac-2`** — Empty search query returns every user's email to anonymous callers (`app/routes.py:27`) — rejected at s5, `reason_code: DUPLICATE_OF` of `e158d9818b60deac`. same sink as e158d9818b60deac (app/routes.py:37), reported by another lens

- **`950da6df3a569e17-3`** — Live-prefixed Acme Payments API key hardcoded in config.py (`app/config.py:15`) — rejected at s5, `reason_code: DUPLICATE_OF` of `950da6df3a569e17`. same sink as 950da6df3a569e17 (app/config.py:15), reported by another lens

- **`96339b83e42a272b-2`** — Staging deploy-service bearer token hardcoded in build/deploy.sh (`build/deploy.sh:6`) — rejected at s5, `reason_code: DUPLICATE_OF` of `96339b83e42a272b`. same sink as 96339b83e42a272b (build/deploy.sh:6), reported by another lens

- **`e28a3cb974f354ec-2`** — Unvalidated next parameter in /go redirects to any external site (`app/routes.py:71`) — rejected at s5, `reason_code: DUPLICATE_OF` of `e28a3cb974f354ec`. same sink as e28a3cb974f354ec (app/routes.py:71), reported by another lens

- **`e158d9818b60deac-3`** — Unauthenticated /search with empty query returns every user's email (`app/routes.py:27`) — rejected at s5, `reason_code: DUPLICATE_OF` of `e158d9818b60deac`. same sink as e158d9818b60deac (app/routes.py:37), reported by another lens

- **`1e008ea161c84888-2`** — Passwords stored as unsalted MD5 hashes (`app/auth.py:18`) — rejected at s5, `reason_code: DUPLICATE_OF` of `1e008ea161c84888`. same sink as 1e008ea161c84888 (app/auth.py:18), reported by another lens

- **`950da6df3a569e17-4`** — Acme Payments live API key hardcoded in config module (`app/config.py:15`) — rejected at s5, `reason_code: DUPLICATE_OF` of `950da6df3a569e17`. same sink as 950da6df3a569e17 (app/config.py:15), reported by another lens

- **`96339b83e42a272b-3`** — Staging deploy-service bearer token hardcoded in deploy script (`build/deploy.sh:6`) — rejected at s5, `reason_code: DUPLICATE_OF` of `96339b83e42a272b`. same sink as 96339b83e42a272b (build/deploy.sh:6), reported by another lens

## 6. Coverage

- **Chunks:** 4/4 planned chunks completed
- **Files:** 9/9 files in scope examined
- **Lenses run:** `logic-bug`, `access-control`, `feature-abuse`, `obvious-things`, `crypto`, `batch-etl`
- **Fact-verification (s10):** 9 checked · 0 skipped (unchanged)

Lenses skipped (7):

| Lens | Reason |
|---|---|
| `wildcard` | 9 files in scope; gate is more than 50 |
| `deserialization` | no deserializer API in use |
| `iac` | no IaC or CI configuration present; build/deploy.sh is a hand-run deploy script |
| `ai-llm` | no prompt building, LLM SDK or MCP use |
| `client-side` | JSON API only; no SPA, extension or webview code |
| `web-protocol-auth` | no session or token issuance and no custom HTTP parsing; /login only compares a hash (covered by chunk C3) |
| `memory-safety` | pure Python, no native or unsafe memory code |

**Truncation notes.**

- id collision at s5: 2a6b4686852209f7 shared by app/exports.py:25, app/exports.py:41; suffixed by sink_ref line

## 7. Since last run

Mode: fresh. Prior runs: run 1 — 2026-11-04 — 8 confirmed; run 2 — 2026-11-04 — 8 confirmed.

- **New:** `0d8fb43b27bc77bd` (first seen run 3), `e28a3cb974f354ec` (first seen run 3), `950da6df3a569e17` (first seen run 3), `11cf639277f83687` (first seen run 3), `2a6b4686852209f7-2` (first seen run 3), `2a6b4686852209f7` (first seen run 3), `1e008ea161c84888` (first seen run 3), `96339b83e42a272b` (first seen run 3), `e158d9818b60deac` (first seen run 3)
- **Carried:** none
- **Regressed:** none
- **No longer detected:** No prior-run findings are absent this run.

## 8. Closing note

These are LLM-generated triage candidates requiring human review, not confirmed vulnerabilities. The call-graph and reachability reasoning behind them is a best-effort textual read, not a compiled one, and can miss dynamic dispatch, reflection, and framework routing.
