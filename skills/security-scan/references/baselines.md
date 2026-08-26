# Repo-kind minimum-baseline checklists (s2 threat model)

Used as a floor, not a ceiling: rank each item against the actual codebase and only keep it as a
threat if a matching surface genuinely exists in this repo. A repo can match more than one kind —
union the checklists.

## web-api
Network entry points present, or a recognizable web-framework manifest (Express, Fastify, Flask,
Django, FastAPI, Spring, Rails, Laravel, ASP.NET, …).

- OWASP A01 Broken Access Control — IDOR, path traversal, forced browsing, privilege escalation.
- OWASP A02 Cryptographic Failures — weak/missing crypto, plaintext secrets/transport.
- OWASP A03 Injection — SQL/NoSQL/OS/LDAP/template/header injection.
- OWASP A04 Insecure Design — missing rate-limit, trust-boundary assumptions baked into the design.
- OWASP A05 Security Misconfiguration — default creds, debug mode on, permissive CORS.
- OWASP A07 Identification & Authentication Failures — weak session handling, missing MFA, JWT
  flaws (alg confusion, missing signature check, weak secret).
- OWASP A08 Software & Data Integrity Failures — unsafe deserialization, unsigned updates.
- OWASP A10 Server-Side Request Forgery.
- XSS — reflected, stored, or DOM-based.
- CSRF / state-changing GET requests.

## mobile
`AndroidManifest.xml`, `Info.plist`, or `Podfile` present.

- OWASP M1 Improper Credential Usage — hardcoded keys, token leakage.
- OWASP M3 Insecure Authentication/Authorization.
- OWASP M5 Insecure Communication — no certificate pinning, cleartext traffic allowed.
- OWASP M8 Security Misconfiguration — exported components, debuggable build.
- OWASP M9 Insecure Data Storage — world-readable shared prefs, unencrypted local DB.

## native
C/C++/Rust/Objective-C is a primary language.

- CWE-119 / CWE-787 — buffer overflow (stack or heap write out-of-bounds).
- CWE-416 — use-after-free / double-free.
- CWE-190 — integer overflow leading to an undersized allocation.
- CWE-134 — format-string vulnerability.
- CWE-362 — TOCTOU / race condition.
- CWE-78 — OS command injection via `system()`/`exec()`.

## iac
`.tf`, `Chart.yaml`, `values.yaml`, or `kustomization.yaml` present.

- Over-permissive IAM/RBAC — wildcard actions, cluster-admin bindings.
- Public network exposure — `0.0.0.0/0` ingress, `hostNetwork`, public storage buckets.
- Secrets committed in plaintext or plain env vars.
- Privileged or root containers, missing `securityContext`.
- Disabled TLS / unencrypted storage classes.

## library
None of the above apply.

- Injection via untrusted caller input (SQL/OS/path).
- Unsafe deserialization (pickle / `yaml.load` / `XMLDecoder` / `ObjectInputStream`).
- Path traversal in file-handling APIs.
- ReDoS / algorithmic-complexity DoS.
