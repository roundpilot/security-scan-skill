---
name: security-scan
description: >
  Runs a 9-stage agentic SAST review (survey, threat-model, decompose, deep-dive, prefilter,
  adversarial-verify, dedup, chain, report) entirely through Claude Code's own
  Read/Glob/Grep/Bash/Agent tools — no separate scanner install, no separate API key. Produces a
  Markdown report with CWE/CVSS-rated findings, exploit chains, and a rejected-findings audit
  trail. Use this whenever the user asks to security-scan, audit, pentest, or vulnerability-scan
  a codebase/repo, wants a SAST-style review, asks to find vulnerabilities or security issues in
  a project. This is a real, thorough, multi-pass
  review meant to replace running a dedicated scanner tool — don't substitute a quick
  grep-for-eval() skim when this skill applies. ALWAYS confirm the target repo path and get
  explicit authorization to scan it before starting.
---

# Security Scan (agentic SAST)

You are about to act as a 9-stage static-application-security-testing pipeline, running the
whole thing yourself with your own tools instead of a separate scanner binary. Each stage below
mirrors a proven agentic-SAST design: survey → threat-model → decompose → deep-dive → prefilter →
adversarial-verify → dedup → chain → report. The stages exist in this order for a reason — each
one narrows or hardens what the previous stage produced, and skipping one (especially s6
adversarial-verify) is the single biggest cause of a report full of false positives that burns
the reader's trust.

Findings are **triage candidates for human review, not confirmed vulnerabilities.** Say so in
the report. Runs are non-deterministic — a second pass may find different things.

## 0. Before you start

Confirm two things with the user if either is unclear from context:

1. **Target repo path.** Don't guess at a path from an ambiguous reference.
2. **Authorization to scan it.** This is a real vulnerability hunt with exploit scenarios and
   severity ratings — never run it against a repo without the user's confirmation that they're
   authorized to assess it (their own project, an engagement they're on, a CTF target, etc.).
   If they've already made this obvious (e.g. "scan my repo at ~/foo"), you don't need to
   re-ask, but don't skip it when scope is unclear (a third-party path, a URL, a repo they
   merely mentioned in passing).

Also worth a quick check: roughly how big is the repo (`git ls-files | wc -l` or similar)? A
directory of 20 files and a monorepo of 20,000 need different chunking — see s3.

## 1. Survey (s1)

Explore with Glob/Grep/Read — don't read every file cover to cover yet, this stage builds a map:

- **Primary language(s)** and rough module breakdown (name, files, one-line purpose each).
- **Entry points**: anywhere untrusted input enters — HTTP/RPC handlers, IPC, file parsers, CLI
  arg parsers, deserializers, message-queue consumers. Tag each `network | ipc | file | cli |
  deserialization | other`, and whether it's reachable without authentication.
- **Unsafe sinks**: dangerous operations an entry point's data might reach — `exec`/`eval`/
  `system`, `pickle.loads`/`yaml.load`/other deserializers, `strcpy`/`sprintf`/raw memcpy, raw
  SQL string concatenation, file-path joins that touch the filesystem, etc. Adapt the sink list
  to the language(s) you actually find.
- **A rough call graph** from entry points toward sinks — good enough to reason about reachability,
  not a compiled call graph. Note explicitly that this is a *textual* read: dynamic dispatch,
  reflection, and framework routing (e.g. annotation-based routes) can hide real paths from you.

Exclude `.git`, `node_modules`, `vendor`, `dist`, `build`, `.venv`, and test/fixture/mock
directories from being scanned as attack surface — but do glance at them if they hold committed
secrets (test fixtures are a very common place to find a real leaked credential; see s4/s5).

Keep this stage's output in your own working notes (you don't need a formal schema) — you'll
reference it constantly in later stages.

## 2. Threat model (s2)

From the survey — not from re-reading raw code — reason about what this system *is*:

- **System context**: 1–3 sentences on what it does, who runs it, where (service/CLI/library/
  batch job).
- **Assets**: what it protects or produces (PII, payment data, secrets, credentials, process
  integrity, service availability, downstream consumers). Tag sensitivity `low|medium|high|critical`.
- **Trust boundaries**: every place untrusted input enters or privilege changes. Name the
  crossing (e.g. "unauth network → application logic", "tenant A → shared DB").
- **Threats**: for each trust boundary, walk STRIDE (**S**poofing, **T**ampering, **R**epudiation,
  **I**nfo-disclosure, **D**oS, **E**levation) and write down the threats that are actually
  plausible for this boundary — don't force all six onto every boundary. Each gets an id (T1, T2,
  …), an `actor` (`remote_unauth|remote_auth|adjacent_network|local_user|local_admin|
  supply_chain|insider`), the `surface` (which boundary), the `asset` at risk, `impact`
  (`low|medium|high|critical|existential`), `likelihood` (`very_rare|rare|possible|likely|
  almost_certain`), current `controls`, and any supporting `evidence`. **Every trust boundary
  needs at least one threat** — if a boundary genuinely has no plausible threat, that's worth a
  sentence explaining why, not silence.

Classify the repo's kind(s) — a repo can be more than one — and apply the matching baseline
checklist from `references/baselines.md` as a floor, not a ceiling: rank each baseline item
against *this* codebase and only keep it as a threat if a matching surface actually exists.

- `web-api` — network entry points present, or a web framework manifest (Express/Flask/Spring/…)
- `mobile` — `AndroidManifest.xml` / `Info.plist` / `Podfile` present
- `native` — C/C++/Rust/Objective-C is a primary language
- `iac` — `.tf`, `Chart.yaml`, `values.yaml`, `kustomization.yaml` present
- `library` — none of the above apply

## 3. Decompose (s3)

Turn the survey + threat model into a **risk-ranked hunting plan** — a list of chunks, each a
coherent set of files to deep-dive together, each citing which threat (T-id) it tests.

- **Rank by risk**: an unauth-reachable entry point whose data flow reaches an unsafe sink in the
  same chunk ranks highest. Walk the call graph from entry points to sinks and group the files
  on that path into one chunk (the researcher needs source *and* sink together to confirm a real
  data-flow finding — this is the single highest-signal chunk type).
- **Every chunk needs a specific hypothesis**, not "look for bugs here" — e.g. "unauth file-upload
  handler at `UploadController.java:40` writes to a path built from the client-supplied filename;
  check whether it's sanitized before reaching `Files.write` at `StorageService.java:88`."
- **Specialist sweeps** — repo-wide passes for bug classes that a per-file read misses because
  they're cross-cutting. Gate each on whether the repo actually has matching surface (don't run a
  sweep with zero possible findings). Each specialist below has a full lens brief — its detailed
  "where to look first" checklist **and** a HARD GATE that suppresses that class's characteristic
  false positive — in `references/specialist-lenses.md`; pass the matching lens verbatim to the
  sweep agent (see s4). The one-liners here are only the gate + focus:
  - `crypto` — weak/missing crypto, key handling, JWT alg-confusion, IV reuse, non-CSPRNG.
    Gate: any crypto API usage found (AES/RSA/HMAC/SHA/MD5/JWT/etc).
  - `logic-bug` — TOCTOU races, state-machine flaws, sentinel/overflow. **Always on.**
  - `access-control` — IDOR/BOLA, missing authz, privilege escalation, mass assignment, tenant
    leakage. Gate: any network/IPC or unauth-reachable entry point exists.
  - `deserialization` — unsafe `readObject`/`pickle`/`yaml.load`/`BinaryFormatter` → RCE. Gate:
    a matching deserialization API is actually used.
  - `batch-etl` — path traversal, COMP-3/EBCDIC parsing, CSV formula injection. Gate: file/cli
    entry points exist, or COBOL/JCL is present.
  - `iac` — wildcard IAM, public exposure, root containers, CI command injection. Gate: Terraform/
    Dockerfile/k8s/Helm/GitHub-Actions/Ansible files exist.

  Default-active specialists: `crypto, logic-bug, access-control, batch-etl, iac`.
- **Size chunks sensibly**: small enough that you (or a delegated agent) can actually read every
  line, not skim. For a large repo, prefer many small, sharply-hypothesized chunks over a few huge
  ones.

## 4. Deep-dive (s4)

This is where you actually read code and produce findings. For each chunk, read every file in
scope fully — don't stop at the first hit — and apply the quality bar, exclusion rules, self-
verification gate, and severity guidance from `references/stage-prompts.md` **verbatim** (they're
the accumulated false-positive-suppression logic of this whole methodology; don't paraphrase them
away). In short:

- Trace data flow concretely: where untrusted input enters, how it reaches the dangerous
  operation. No traced flow = no finding.
- Check for upstream protections *before* reporting — validation, sanitization, framework
  safeguards, auth gates.
- Every finding needs a concrete exploit: specific input, specific impact. "Could potentially" is
  not a finding.
- Insecure-transport directives committed to the repo (`sslVerify=false`, `curl -k`,
  `InsecureSkipVerify`, a README that instructs disabling TLS verification) count as findings even
  though they're not "code" in the traditional sense.
- Output-side injection (unescaped CSV cells, HTML report generation, log lines a downstream tool
  parses) is a sink too — don't only hunt input-side.
- Don't stop at one finding per chunk — files in scope routinely hold several unrelated issues.
- **For Java chunks**, also apply the matching framework block(s) from
  `references/framework-hints-java.md` — check which of that file's markers appear in the chunk's
  source (Spring, JAX-RS, JPA/Hibernate, MyBatis, Struts 2, raw Servlet, Android) and fold the
  matching block's checklist into the hunt. These carry framework-specific bug classes (SpEL
  injection, MyBatis `${}` SQLi, Struts OGNL, JPA IDOR, exported Android components) a generic Java
  read misses. A chunk can match several — apply all that do.

**How to execute this stage**: for anything beyond a handful of chunks, delegate to the `Agent`
tool — spawn one agent per chunk (or per specialist sweep) in parallel, in a single message so
they run concurrently. Give each agent: the chunk's file list, its specific hypothesis, and the
full quality-bar/exclusion-rules/self-verification/severity-guidance text from
`references/stage-prompts.md`. **For a specialist-sweep agent, also paste the matching lens from
`references/specialist-lenses.md` verbatim** — its checklist and HARD GATE are what make the sweep
worth more than a generic "look for crypto bugs" prompt. Ask it to return findings using the schema
in that same reference file. For a small repo (a handful of chunks), it's fine to just do this inline yourself instead of
spawning agents — use judgment on scale. Only reach for the `Workflow` tool if the user has
separately opted into multi-agent orchestration; plain parallel `Agent` calls are enough here.

## 5. Pre-filter (s5)

Mechanical, no extra reasoning pass needed — apply these rules while you compile the finding list
from s4:

- Drop findings in test/mock/example/fixture paths **unless** they report a hardcoded credential
  or secret — a committed secret is real risk regardless of where it lives in the tree.
- Drop findings citing a file that doesn't actually exist in the repo (a hallucinated path).
- Drop findings below confidence 0.5, or missing both a `source_ref` and `sink_ref`.
- Collapse same-file + same-vuln-class findings within roughly 10 lines of each other as trivial
  duplicates (keep one).

## 6. Adversarial verify (s6)

For every survivor, run a **second, independent, skeptical pass** whose only job is to try to
prove the finding wrong. This is the stage that separates a credible report from a noisy one —
don't skip it even under time pressure.

- Re-open the cited file/line yourself — treat the s4 description as a claim, not evidence.
- Walk the call chain outward: grep for callers, follow the data backward until you reach an
  external entry point or run out of callers. No external entry point → not exploitable.
- Actively hunt for a defeating control: input validation/allow-lists, framework
  encoding/parameterization, type/length constraints, an authz gate in front of the route, a
  feature flag that disables the path in prod, or the code simply being test-only/dead.
- If you find a control, probe whether it covers *every* route to the sink or just the one you
  happened to read.
- **Verdict**: `TRUE_POSITIVE` only when you reached an external/lower-privileged entry point AND
  no control fully closes the path AND the impact is real, not hypothetical. Otherwise
  `FALSE_POSITIVE`. Confidence 8–10 means you actively searched for the opposite verdict and
  couldn't support it; ≤5 means you're guessing — say so.
- Score a CVSS 3.1 base vector against the claimed impact even on a `FALSE_POSITIVE` (it still
  feeds severity calibration if the verdict is later revisited): `CVSS:3.1/AV:N|A|L|P/AC:L|H/
  PR:N|L|H/UI:N|R/S:U|C/C:N|L|H/I:N|L|H/A:N|L|H`.
- Drop everything that doesn't come back `TRUE_POSITIVE` at meaningful confidence.

**How to execute**: delegate to the `Agent` tool, one agent per surviving finding, in parallel,
briefed with exactly this adversarial mandate (see `references/stage-prompts.md` for the full
verifier brief) — a fresh agent with no attachment to the finding is much better at genuinely
trying to kill it than you continuing in the same context that just found it. For a small number
of findings it's fine to do this yourself inline instead.

## 7. Dedup (s7)

Collapse findings that describe the **same underlying defect** — the test is "would one
engineering fix close both?":

- Same defect, different label or line.
- Both trace back to one shared helper/utility.
- One missing global control (auth filter, CSRF token, output encoder) filed once per affected
  route.
- A cause/effect pair on one flow (missing validation + the injection it enables).
- One insecure setting/default read at several call sites.

Keep separate when the fixes land in genuinely different functions/files and neither fix covers
the other, or the same CWE class recurs independently in unrelated code (two unrelated
string-built SQL queries each need their own patch). Attach collapsed instances as "also seen at"
locations under the canonical finding rather than dropping them silently — they're useful evidence
of how widespread the pattern is.

## 8. Chain analysis (s8)

Now look at the **entire surviving finding set together** — this stage explicitly needs everything
in view at once, so do it inline rather than delegating.

- Reassess true severity per finding: pre-auth or post-auth? Sandboxed? What primitive does it
  actually grant (read, write, control-flow, leak, DoS only)? Anchor to the CVSS band when one
  exists: Critical 9.0–10.0, High 7.0–8.9, Medium 4.0–6.9, Low 0.1–3.9.
- Hunt for chains more dangerous than any single bug: an info leak plus a memory-corruption bug;
  a logic flaw that bypasses auth combined with a post-auth bug (= a pre-auth exploit); a new
  finding that combines with a known unpatched CVE in a dependency.
- If a genuine compensating control blocks a chain, say so and downrank it rather than reporting
  the theoretical max severity.
- For each chain: a title, the ordered finding steps, severity, any blocking controls, and a plain
  narrative.

## 9. Report (s9)

Produce **two outputs** — a Markdown report and an interactive HTML dashboard. For any exploit
chains with a concrete multi-step PoC, also generate a standalone PoC HTML per chain.

### 9a. Markdown report

Write to `<target-repo>/security-scan/<name>_<date>_report.md` (create the directory if needed):

1. **Executive summary** — a table of finding counts by severity (Critical/High/Medium/Low/Info).
2. **Findings**, grouped by severity, each with: CWE, file:line, impact (2–3 plain-language
   sentences), exploit scenario, preconditions, and a concrete recommendation naming the specific
   location and change needed.
3. **Exploit chains**, if any were found in s8.
4. **Positive controls observed** — don't only report bad news; call out things done right
   (parameterized queries, CSRF protection, claims-based auth, etc.) so the report reads as a
   balanced assessment, not a hit list.
5. **Audit trail appendix** — findings that were found and rejected, and why (`FALSE_POSITIVE`,
   test-path exclusion, low-confidence, duplicate). This is what lets a reviewer trust the report
   didn't just cherry-pick.
6. A closing note, verbatim in spirit: *these are LLM-generated triage candidates requiring human
   review, not confirmed vulnerabilities; the call-graph/reachability reasoning behind them is a
   best-effort textual read, not a compiled one, and can miss dynamic dispatch, reflection, and
   framework routing.*

### 9b. Interactive HTML report

Read the template at `assets/report-template.html`. Copy it to
`<target-repo>/security-scan/<name>_<date>_report.html` and replace the `{{PLACEHOLDER}}` tokens
with actual scan data. The template comment block at the top lists every placeholder:

- **Header**: `{{APP_NAME}}`, `{{APP_DESCRIPTION}}`, `{{TARGET_PATH}}`, `{{SCAN_DATE}}`,
  `{{FILE_COUNT}}`, `{{TECH_STACK}}`
- **Stats**: `{{TOTAL_FINDINGS}}`, `{{CRITICAL_COUNT}}`, `{{HIGH_COUNT}}`, `{{MEDIUM_COUNT}}`,
  `{{LOW_COUNT}}`, `{{CHAIN_COUNT}}`
- **Pipeline**: `{{RAW_FINDINGS}}`, `{{FILTERED_COUNT}}`, `{{VERIFIED_COUNT}}`, `{{DEDUPED_COUNT}}`
- **Findings**: Replace `{{FINDINGS_HTML}}` with the actual HTML for all findings, chains, and
  positive controls, using the card structures documented in the template's HTML comments:
  - `vuln-card` with severity class, `vuln-header`/`vuln-body`, `callout-exploit`, `callout-recommend`
  - `chain-card` with `chain-flow` step badges and `chain-arrow` connectors
  - `positive-card` for observed security controls
  - Group findings by severity tier in `section` divs with `sev-dot` indicators

### 9c. PoC HTML (when applicable)

For exploit chains that have a concrete, demonstrable multi-step attack — especially those
involving client-side crypto, token forgery, permission manipulation, or state tampering — read
the template at `assets/poc-template.html` and create a standalone PoC HTML at
`<target-repo>/security-scan/poc_<chain_id>_<short_name>.html`.

Replace the `{{PLACEHOLDER}}` tokens:
- **Header**: `{{POC_TITLE}}`, `{{TARGET_APP}}`, `{{PRIMARY_VULN}}`, `{{GEN_DATE}}`
- **Phases**: Replace `{{POC_PHASES}}` with `phase-section` divs — one per exploit step, each with
  a numbered badge, description, `code-title`/`code-block` for source references, `form-group` for
  interactive inputs, `btn-group` for action buttons, and `output-block` for results.
- **Script**: Replace `{{POC_JS}}` with the actual exploit logic (encrypt/decrypt round-trips, token
  forging, state manipulation). For crypto, inline the library code — don't use CDN links.
- **Custom CSS**: Replace `{{CUSTOM_CSS}}` with any exploit-specific styles (highlight classes, etc.)

Only generate PoC HTML when there's a real, concrete exploit to demonstrate — not for every chain.

### Reporting to the user

Report the finding counts, severity breakdown, and the file paths (Markdown report, HTML report,
and any PoC files) back to the user in the chat — don't make them go find the files themselves.

## Reference

`references/baselines.md` — the OWASP/CWE minimum-baseline checklists per repo kind, used in s2.
`references/stage-prompts.md` — the verbatim quality-bar / exclusion-rules / self-verification /
exhaustiveness / severity-guidance text for s4, the adversarial-verifier brief for s6, and the
finding-record schema. Read these into context before running s2/s4/s6 — don't reconstruct them
from memory once you've read them once; re-read on a fresh session.
`references/specialist-lenses.md` — the full lens brief (detailed "where to look" checklist + HARD
GATE) for each of the 6 specialist sweeps in s3. Read the matching lens before running a specialist
sweep and pass it verbatim into that sweep's `Agent` call.
`references/framework-hints-java.md` — framework-specific bug-class checklists for Java chunks
(Spring, JAX-RS, JPA/Hibernate, MyBatis, Struts 2, Servlet, Android). In s4, apply the block(s)
whose markers appear in a Java chunk's source.
`assets/report-template.html` — interactive HTML report template with `{{PLACEHOLDER}}` tokens.
Read it during s9, replace placeholders with scan data, and generate `{{FINDINGS_HTML}}` using the
vuln-card / chain-card / positive-card patterns documented in the template's HTML comments.
`assets/poc-template.html` — interactive PoC HTML template with `{{PLACEHOLDER}}` tokens. Read it
during s9 for chains that have a concrete multi-step exploit. Replace `{{POC_PHASES}}` with
phase-section HTML and `{{POC_JS}}` with the exploit logic.
