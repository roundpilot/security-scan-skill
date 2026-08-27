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

Write to `<target-repo>/security-scan/<name>_<date>_run-<n>_report.md` (create the directory if
needed; `<n>` is this run's `run.n`) — run-granular, not just date-granular, so a second run on
the same day does not silently overwrite the first run's rendered report:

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
`<target-repo>/security-scan/<name>_<date>_run-<n>_report.html` and replace the `{{PLACEHOLDER}}`
tokens with actual scan data read from `findings.json`. The template comment block at the top
lists every placeholder. This map must stay exhaustive — every `{{PLACEHOLDER}}` token that
actually appears anywhere in `assets/report-template.html` belongs in one of the bullets below;
an uncovered slot is exactly what forces whoever renders next to invent a value, which is how the
stale CVSS/pipeline/APP_DESCRIPTION slots happened in the first place:

- **Header**: `{{APP_NAME}}`, `{{TARGET_PATH}}`, `{{SCAN_DATE}}`, `{{FILE_COUNT}}`,
  `{{TECH_STACK}}`, `{{COMMIT}}`, `{{DIRTY}}` — from `run`. There is no `{{APP_DESCRIPTION}}` slot:
  `run` has no free-text description field, and inventing prose to fill one would violate the
  rendering contract (no fact may appear in a rendered artifact that is not present in
  `findings.json`), so the header subtitle carries `{{APP_NAME}}` alone. `{{COMMIT}}` is
  `run.commit` verbatim when it is a string, or the literal text "not a git repository" when it is
  `null` — that null has a specific documented meaning (`findings-schema.md`: "null if not a
  repo"), so rendering it as that meaning is restating a fact already in `findings.json`, not
  inventing one. `{{DIRTY}}` renders `run.dirty` as `clean` (false) or `dirty (uncommitted
  changes)` (true). Both exist so a reader can reproduce a finding against the exact tree that was
  scanned, not just the repository in general.
- **Stats**: `{{TOTAL_FINDINGS}}`, `{{CRITICAL_COUNT}}`, `{{HIGH_COUNT}}`, `{{MEDIUM_COUNT}}`,
  `{{LOW_COUNT}}`, `{{CHAIN_COUNT}}` — counted from `findings[]` / `chains[]`. `{{TOTAL_FINDINGS}}`
  is the post-s10 count: everything still in `findings[]` once fact-verification is done, which is
  also what feeds the S10 pipeline tile below.
- **Pipeline** (all eleven stage tiles, S1–S11): `{{FILE_COUNT}}` (S1) from `run.file_count`,
  `{{RAW_FINDINGS}}` (S4) from `coverage.stage_counts.raw`, `{{FILTERED_COUNT}}` (S5) from
  `coverage.stage_counts.filtered`, `{{VERIFIED_COUNT}}` (S6) from `coverage.stage_counts.verified`,
  `{{DEDUPED_COUNT}}` (S7) from `coverage.stage_counts.deduped` (and reused verbatim on the S9
  tile — nothing is dropped between dedup and emit-JSON, s9 only packages and validates what
  s7/s8 already produced), `{{TOTAL_FINDINGS}}` (reused on the S10 tile — the count left in
  `findings[]` after fact-verification). S2, S3, and S11 carry no scan-derived value, only a
  static method label already fixed in the template markup (`STRIDE`, `chunks`, `MD + HTML`
  respectively) — same treatment S2/S3 already had before S9–S11 existed, not a new pattern.
- **Findings**: replace `{{FINDINGS_HTML}}` with the HTML for every finding, chain, positive
  control, rejected finding, and the coverage/cross-run summaries, using the card structures
  documented in the template's own HTML comments, **in this order** (mirrors the Markdown
  report's section order for parity between the two artifacts): findings by severity tier, exploit
  chains, positive controls, audit trail, coverage, since last run.
  - `vuln-card` (severity class, `vuln-header`/`vuln-body`, `callout-exploit`,
    `callout-recommend`) — one per `findings[]` entry, grouped by severity tier in `section` divs
    carrying a `data-tier` attribute (the in-page filter keys off it), with `sev-dot` indicators
    and a live `tier-count` span holding the section's finding count. Each card carries five
    badges in `vuln-meta`: a `badge-sev` showing the severity tier as text (`CRITICAL`/`HIGH`/…,
    from `severity.overall` — this is what keeps the severity readable once colour is gone, e.g.
    printed in greyscale), a `badge-cwe` showing `cwe`, a `badge-conf` showing
    `confidence.score`, and a `badge-cvss` showing the finding's `cvss_vector` **verbatim** — the
    vector string itself, e.g. `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N`, never a computed
    numeric score. `findings.json` carries no such number, so displaying one would again violate
    the rendering contract — this is exactly the mistake `badge-cvss` replaces. A `badge-status`
    sits next to the title showing `status` (`carried`/`regressed`, each with "first seen run
    `first_seen_run`") — omitted entirely when `status` is `new`, since a first-run finding gains
    nothing from being told it is new as of the run it was found in. Inside `vuln-body`:
    `description` renders **verbatim and in full** (no truncation, no paraphrase, and no appended
    facts such as an "also seen at" clause that is not literally present in that field — the
    dedicated "Also Seen At" block below is where that fact belongs); `source_ref`/`sink_ref`
    render verbatim with no invented parenthetical annotation; an "Also Seen At" block lists
    `also_seen_at` as `vuln-location` pills and is omitted entirely when the array is empty; a
    "Confidence" block shows `confidence.score` alongside `confidence.reason` verbatim; a "Threat
    Model" block lists `threat_ids` as `badge-threat` pills and is omitted entirely when the array
    is empty.
  - `chain-card` (`chain-flow` step badges, `chain-arrow` connectors) — one per `chains[]` entry.
  - `positive-card` — one per `positive_controls[]` entry.
  - **Audit trail**: one `rejected-card` per `rejected[]` entry — `vuln-id.rejected` showing `id`,
    the title, a `badge-reason` showing `reason_code`, a `badge-stage` showing
    `rejected_at_stage`, a "Reason" block with `reason` verbatim, and a "Location" line with
    `file`:`line_start`, plus " · duplicate of `duplicate_of`" only when `reason_code` is
    `DUPLICATE_OF`, plus " · scored `cvss_vector`" only when `cvss_vector` is non-null. When
    `rejected[]` is empty, render the section's `empty-state` text ("No candidates were rejected
    this run (`rejected` is empty).") instead of the card list — **never omit the section
    outright**: an absent section reads the same as "nothing to report" and "nobody looked," and
    those are different facts; run 2 of the `vulnerable-app` fixture is the empty case, run 1 is
    the non-empty case.
  - **Coverage**: always rendered, never omitted (see "Coverage disclosure" below). A
    `mini-stat-grid` shows `chunks_completed`/`chunks_planned` and `files_examined`/
    `files_in_scope`; a "Lenses Run" line renders `coverage.lenses_run` comma-joined (same
    convention as the header's `{{TECH_STACK}}`); a "Lenses Skipped" block renders one `skip-item`
    per `coverage.lenses_skipped` entry, each showing both `lens` and `reason` — never the lens
    names alone, since the reason is what lets a reader tell a correctly-gated-off lens from a
    real coverage gap; a "Truncation Notes" block renders one paragraph per
    `coverage.truncation_notes` entry verbatim, or "No truncation this run." when the array is
    empty.
  - **Since last run**: always rendered. A "Run Info" line states `run.mode` and `run.prior_runs`
    (as "none (first recorded run)" when empty, otherwise one "run `n` — `date` — `findings_count`
    confirmed" clause per entry), followed by a `mini-stat-grid` tallying this run's `findings[]`
    by `status` (new/carried/regressed counts). This restates only fields `findings.json` states
    directly for *this* run. It deliberately does not compute an "apparently fixed" list: that
    requires diffing this run's finding ids against a prior run's known-confirmed id set, which
    `cross-run.md` describes as coming from the full run-history snapshots the Markdown report has
    access to at render time, not from anything present in this run's own `findings.json` — adding
    that computation to this template would mean either inventing it here (a rendering-contract
    violation) or silently duplicating logic that already lives in the Markdown path. If a future
    revision wants HTML parity on that specific list, it needs its own explicit data source first.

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
be surfaced somewhere visible in **both** the Markdown report and the HTML report, never silently
dropped from either — fold them into the executive summary or a short "Coverage" subsection in
the Markdown, either is fine, and use the HTML template's dedicated Coverage section (see above)
in the HTML; omitting them from either artifact is not fine. Silent truncation reads as full
coverage: a reader with no visibility into a gated-off lens or a dropped chunk has no way to tell
a clean bill of health from a review that never looked. This is not a hypothetical: an earlier
revision of the HTML template had no Coverage slot at all, so a run with several lenses gated off
rendered a dashboard indistinguishable from one where every lens ran — the two `vulnerable-app`
fixtures (8 lenses skipped in both runs) are the regression check for this.
