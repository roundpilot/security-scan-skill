# Repo-kind minimum-baseline checklists (s2 threat model)

*Modified from [visa/visa-vulnerability-agentic-harness](https://github.com/visa/visa-vulnerability-agentic-harness) (Apache License 2.0, Copyright 2026 Visa, Inc.). See NOTICE for details.*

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

## STRIDE walkthrough and threat-record fields (s2)

For each trust boundary identified in s2, walk STRIDE (**S**poofing, **T**ampering,
**R**epudiation, **I**nfo-disclosure, **D**oS, **E**levation) and write down the threats that are
actually plausible for that boundary — don't force all six onto every boundary. Every trust
boundary needs at least one threat; if a boundary genuinely has none, that's worth a sentence
explaining why, not silence.

Each threat gets:

- `id` — T1, T2, …
- `actor` — `remote_unauth | remote_auth | adjacent_network | local_user | local_admin |
  supply_chain | insider`
- `surface` — which trust boundary this crosses
- `asset` — the asset at risk (from `SKILL.md`'s s2 assets step)
- `impact` — `low | medium | high | critical | existential`
- `likelihood` — `very_rare | rare | possible | likely | almost_certain`
- `controls` — current mitigations, if any
- `evidence` — supporting citation from the s1 survey

`s3` reads these threat records to rank chunks: a chunk should cite the T-id(s) it tests.
