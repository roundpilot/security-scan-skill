# Reporting reference — s7 dedup rules and the s11 rendering contract

Read this before running s7 or s11. `findings.json` (contract: `findings-schema.md`) is the
pipeline's single source of truth. **No fact may appear in a rendered artifact that is not present
in `findings.json`** — the Markdown report, the HTML dashboard, and any PoC page are all rendered
*from* it, not written independently. This is what keeps the three human-facing artifacts from
disagreeing with each other: they are three views of one document, never three separate write-ups.

## s7 dedup collapse rules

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

## Markdown report (s11)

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
   test-path exclusion, low-confidence, duplicate, hallucinated reference). This is what lets a
   reviewer trust the report didn't just cherry-pick.
6. **Since last run** — new / carried / apparently-fixed, derived per `cross-run.md`: diff this
   run's finding ids against the known-confirmed set from history. An id that drops out is never
   reported as "fixed" — absence is equally consistent with "nobody looked this run." Say "no
   longer detected" (or equivalent) and cross-reference `coverage`: is the lens that would have
   found it in `coverage.lenses_skipped`? Was a relevant chunk planned but not completed? An
   apparently-fixed list rendered without that cross-reference is a guess dressed as a result, not
   a finding.
7. A closing note, verbatim in spirit: *these are LLM-generated triage candidates requiring human
   review, not confirmed vulnerabilities; the call-graph/reachability reasoning behind them is a
   best-effort textual read, not a compiled one, and can miss dynamic dispatch, reflection, and
   framework routing.*

## Interactive HTML report (s11)

Read the template at `assets/report-template.html`. Copy it to
`<target-repo>/security-scan/<name>_<date>_report.html` and replace the `{{PLACEHOLDER}}` tokens
with actual scan data read from `findings.json`. The template comment block at the top lists every
placeholder:

- **Header**: `{{APP_NAME}}`, `{{APP_DESCRIPTION}}`, `{{TARGET_PATH}}`, `{{SCAN_DATE}}`,
  `{{FILE_COUNT}}`, `{{TECH_STACK}}` — from `run`.
- **Stats**: `{{TOTAL_FINDINGS}}`, `{{CRITICAL_COUNT}}`, `{{HIGH_COUNT}}`, `{{MEDIUM_COUNT}}`,
  `{{LOW_COUNT}}`, `{{CHAIN_COUNT}}` — counted from `findings[]` / `chains[]`.
- **Pipeline**: `{{RAW_FINDINGS}}`, `{{FILTERED_COUNT}}`, `{{VERIFIED_COUNT}}`, `{{DEDUPED_COUNT}}`
  — the s4/s5/s6/s7 survivor counts.
- **Findings**: replace `{{FINDINGS_HTML}}` with the HTML for every finding, chain, and positive
  control, using the card structures documented in the template's own HTML comments:
  - `vuln-card` (severity class, `vuln-header`/`vuln-body`, `callout-exploit`,
    `callout-recommend`) — one per `findings[]` entry.
  - `chain-card` (`chain-flow` step badges, `chain-arrow` connectors) — one per `chains[]` entry.
  - `positive-card` — one per `positive_controls[]` entry.
  - Group findings by severity tier in `section` divs with `sev-dot` indicators.

## PoC HTML (s11, when applicable)

Generate a PoC HTML **only** for chains that have a concrete, demonstrable multi-step attack
(`chains[].poc_generated == true`) — not for every chain — especially those involving client-side
crypto, token forgery, permission manipulation, or state tampering. Read the template at
`assets/poc-template.html` and create a standalone PoC HTML at the chain's `poc_path`
(`<target-repo>/security-scan/poc_<chain_id>_<short_name>.html`). A chain with no concrete PoC
keeps `poc_generated: false` and `poc_path: null` — do not force one.

Replace the `{{PLACEHOLDER}}` tokens:
- **Header**: `{{POC_TITLE}}`, `{{TARGET_APP}}`, `{{PRIMARY_VULN}}`, `{{GEN_DATE}}`.
- **Phases**: replace `{{POC_PHASES}}` with `phase-section` divs, one per exploit step in the
  chain's `steps` order, each with a numbered badge, description, `code-title`/`code-block` for
  source references, `form-group` for interactive inputs, `btn-group` for action buttons, and
  `output-block` for results.
- **Script**: replace `{{POC_JS}}` with the actual exploit logic (encrypt/decrypt round-trips,
  token forging, state manipulation). For crypto, inline the library code — don't use CDN links.
- **Custom CSS**: replace `{{CUSTOM_CSS}}` with any exploit-specific styles (highlight classes,
  etc.).

## Coverage disclosure

`coverage.lenses_skipped` (each entry's `lens` and `reason`) and `coverage.truncation_notes` must
be surfaced somewhere visible in the Markdown report, never silently dropped — fold them into the
executive summary or a short "Coverage" subsection, either is fine, omitting them is not. Silent
truncation reads as full coverage: a reader with no visibility into a gated-off lens or a dropped
chunk has no way to tell a clean bill of health from a review that never looked.
