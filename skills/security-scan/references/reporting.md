# Reporting reference — s7 dedup rules and the s11 rendering contract

Read this before running s7 or s11. `findings.json` (contract: `findings-schema.md`) is the
pipeline's single source of truth. **No fact may appear in a rendered artifact that is not present
in `findings.json`** — `assets/render_report.py` renders the Markdown report and the HTML
dashboard from it (those two only), and the agent writes any PoC page from the PoC template, using
only what `findings.json` holds. This is what keeps the three human-facing artifacts from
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

Keep a known-confirmed id as the survivor; re-point every `duplicate_of` and chain step naming a
collapsed id at it. A record restored whole gains no `also_seen_at` for the same location (note
the collapse in `coverage.truncation_notes`); one for a different location leaves the skip set, is
re-hashed, and goes to s10.

## Running the renderer (s11)

Validate, then render, the same file. The renderer does not type-check: the Markdown prints numeric
fields raw, so a string in one reaches the report unescaped. `validate_findings.py` must exit 0
immediately before it.

```bash
python -I skills/security-scan/assets/validate_findings.py <output-dir>/findings.json
python -I skills/security-scan/assets/render_report.py <output-dir>/findings.json --template-dir skills/security-scan/assets --out-dir <output-dir>
```

`<output-dir>` is `<target-repo>/security-scan/`. The renderer creates it if missing and overwrites
existing files of the same name. It writes `<name>_<date>_run-<n>_report.md` and
`<name>_<date>_run-<n>_report.html`: `<name>` is the last component of `run.target_path`, `<date>`
is the first ten characters of `run.date`, and `<n>` is `run.n`. The name is run-granular, not just
date-granular, so a second run on the same day does not overwrite the first run's reports.

Exit codes:
- **0** — both files written. Stdout is the Markdown path, then the HTML path. On Windows the two
  paths can mix `/` and `\`: do not string-compare them, and strip a trailing CR.
- **1** — `findings.json` lacks a field the report needs, or holds a value the report cannot show
  faithfully. Stdout is one line, `missing field for {{SLOT}}: <dotted.path>`, and nothing is
  written. Fix `findings.json`, re-validate, run again; never edit the output. `{{SLOT}}` is a
  template slot or one of three pseudo-slots that are not in the template: `{{MARKDOWN}}`,
  `{{S10_TILE}}` and `{{REPORT_FILENAME}}`. Besides an absent key, exit 1 means an unknown
  `status`, an unknown severity tier, a chain step that is not a finding id, `DUPLICATE_OF`
  without `duplicate_of`, `poc_generated: true` with an empty `poc_path`, `s10_skipped_unchanged`
  above the finding count, a `run.date` not of the form `YYYY-MM-DD…`, a `run.target_path` whose
  final name is empty or holds a control character, or a template slot with no mapped `findings.json` field.
- **2** — usage, I/O or malformed input, with `error: …` on stderr. That includes a non-finite
  number where the renderer prints an integer (`1e999` in `run.n` or `s10_skipped_unchanged`) and a
  template that does not hold the S10 tile text exactly once (see the S10 tile below).

## Markdown report (s11)

The renderer writes a title block (target, date, files scanned, run) and eight sections, always
present and in this order. This list is the renderer's specification; the full sentences in
backticks are fixed copy it emits verbatim:

1. **Executive summary** — a table of finding counts by severity (Critical, High, Medium, Low,
   Informational, Total findings), then one sentence:
   `<N> finding(s): <c> critical, <h> high, <m> medium, <l> low; <k> exploit chain(s); <r> candidate(s) rejected and listed in the audit trail.`
   When the informational tier is non-empty, `, <i> informational` follows the low count.
2. **Findings**, grouped by severity under `### <Tier> severity` headings (non-empty tiers only),
   each with: id, CWE (`—` when null), file:line with its source and sink, CVSS vector,
   confidence, impact (2–3 plain-language sentences), exploit scenario, preconditions, a concrete
   recommendation naming the specific location and change needed, and the code snippet. A carried
   or regressed finding says so in its heading and gives its `first_seen_run` on the id line; a
   history-only finding adds its `commit` (7 characters), a moved one its `moved_from`. With no
   findings the section reads `No findings this run.`
3. **Exploit chains** — one block per chain: severity and CVSS vector, ordered steps, the PoC page
   (`poc_path`, or `none generated`), and the narrative. With none:
   `No exploit chains were identified this run.`
4. **Positive controls observed** — one bullet per control, so the report reads as a balanced
   assessment, not a hit list. With none: `No positive controls were recorded this run.`
5. **Audit trail appendix — findings considered and rejected** — one bullet per `rejected[]`
   entry: id, title, location, stage, `reason_code`, the duplicate target or score when there is
   one, and the reason. This is what lets a reviewer trust the report didn't just cherry-pick.
   With none: `Nothing was rejected this run.`
6. **Coverage** — chunks completed of planned, files examined of in scope, lenses run, the
   `Fact-verification (s10)` line (`<N> checked · <M> skipped (unchanged)`; N and M are defined
   under the S10 tile below), the lenses skipped as a lens/reason table, and the truncation notes.
   With no skips: `No lenses were skipped.` With no notes: `No truncation this run.`
7. **Since last run** — mode and prior runs, then the new / carried / regressed findings with
   their `first_seen_run`, then `No longer detected`: each id in `run.apparently_fixed`, followed by
   `Absence is not proof of a fix; a suffixed id (-2, -3, ...) may have been renumbered rather than fixed; read it against coverage: <completed>/<planned> planned chunks completed; lenses skipped: <lens names, comma-separated, or none>.`
   An id that drops out is never reported as "fixed" — absence is equally consistent with "nobody
   looked this run." With an empty list: `No prior-run findings are absent this run.` Then, only
   when `run.fixed` is not empty, `Fixed this run`: one line per entry with its id, title and reason.
8. **Closing note** — fixed text, never summarised:
   `These are LLM-generated triage candidates requiring human review, not confirmed vulnerabilities. The call-graph and reachability reasoning behind them is a best-effort textual read, not a compiled one, and can miss dynamic dispatch, reflection, and framework routing.`

The two empty-`rejected[]` sentences differ on purpose. The Markdown says
`Nothing was rejected this run.`; the HTML `empty-state` says
`No candidates were rejected this run (<code>rejected</code> is empty).` The renderer's tests pin
both, and the template also documents the second. Both are deliberate: do not edit one to match the
other.

**Markdown values.** Every text value is escaped for the place it lands, so none can forge a
section or open HTML, an inline link, a code span or a block (a bare URL may still autolink in
GitHub-flavoured renderers):
- Prose values (titles, impact, reasons, narratives, notes) print on one line, with `\`, `<`, every
  backtick and `](` backslash-escaped, and a block marker at the head of the line escaped too
  (heading, bullet, ordered-list number, `>`, rule, `~~~`, link definition). `*` and `_` stay live.
- Code-span values (ids, paths and refs, lens names, `reason_code`, `poc_path`, vectors) print as
  written on one line, with nothing escaped. The delimiter is one backtick longer than the longest
  backtick run inside the value; a value that starts or ends with a backtick gets one space of
  padding on each side; an empty value prints as a single space between single backticks, `` ` ` ``.
- The code snippet is a fenced block, verbatim; its fence is longer than any backtick run inside.
- Whitespace runs in a code span collapse to one space. In both outputs, snippets included, CR and
  CRLF become LF and control characters other than tab and newline print as `\xNN`.
- Numeric fields print raw, which is why `validate_findings.py` must pass first.
- `cvss_vector` is always the vector string, never a computed score. `cited_file_hashes` is not
  rendered.

## Interactive HTML report (s11)

The renderer reads `assets/report-template.html`, replaces its `{{PLACEHOLDER}}` tokens with data
from `findings.json`, and writes `<target-repo>/security-scan/<name>_<date>_run-<n>_report.html`.
The template comment block at the top lists the placeholders. This map must stay exhaustive —
every `{{PLACEHOLDER}}` token that actually appears anywhere in `assets/report-template.html`
belongs in one of the bullets below; the renderer exits 1 on a slot it has no mapping for, and an
uncovered slot is what once forced whoever rendered to invent a value, which is how the stale
CVSS/pipeline/APP_DESCRIPTION slots happened in the first place:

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
  is the post-s10 count: everything still in `findings[]` once fact-verification is done. The S10
  pipeline tile below does not reuse it.
- **Pipeline** (all eleven stage tiles, S1–S11): `{{FILE_COUNT}}` (S1) from `run.file_count`,
  `{{RAW_FINDINGS}}` (S4) from `coverage.stage_counts.raw`, `{{FILTERED_COUNT}}` (S5) from
  `coverage.stage_counts.filtered`, `{{VERIFIED_COUNT}}` (S6) from `coverage.stage_counts.verified`,
  `{{DEDUPED_COUNT}}` (S7) from `coverage.stage_counts.deduped` (and reused verbatim on the S9
  tile — nothing is dropped between dedup and emit-JSON, s9 only packages and validates what
  s7/s8 already produced). The S10 tile is not a slot. The renderer replaces the template's literal
  text `{{TOTAL_FINDINGS}} confirmed` with `<N> checked · <M> skipped (unchanged)`, built from
  `findings[]` and `coverage.stage_counts.s10_skipped_unchanged` (M). N counts every finding s10
  actually examined: the `findings[]` entries not skipped plus the `rejected[]` entries with
  `rejected_at_stage: "s10"`. A voided restore that s10 corrected and the fresh s6 then rejected
  (`rejected_at_stage: "s6"`) is not counted in N, an undercount; `stage_counts.verified` keeps its
  s9 value, so the S6 tile can overcount by those records. Both are rare. The renderer exits 2 when that literal text is not found exactly
  once in the template; an `{{S10_RESULT}}` slot is the fix the next time the template is edited.
  S2, S3, and S11 carry no scan-derived value, only a static method label already fixed in the
  template markup (`STRIDE`, `chunks`, `MD + HTML` respectively) — same treatment S2/S3 already
  had before S9–S11 existed, not a new pattern.
- **Findings**: `{{FINDINGS_HTML}}` is the HTML for every finding, chain, positive control,
  rejected finding, and the coverage/cross-run summaries, using the card structures documented in
  the template's own HTML comments, **in this order** (mirrors the Markdown report's section
  order for parity between the two artifacts): findings by severity tier, exploit chains,
  positive controls, audit trail, coverage, since last run. With no findings the first part is an
  `empty-state` reading `No findings this run.`; exploit chains and positive controls are omitted
  when there are none; the audit trail, coverage and since last run are always present.
  - `vuln-card` (severity class, `vuln-header`/`vuln-body`, `callout-exploit`,
    `callout-recommend`) — one per `findings[]` entry, grouped by severity tier in `section` divs
    carrying a `data-tier` attribute (the in-page filter keys off it), with `sev-dot` indicators
    and a live `tier-count` span holding the section's finding count. The `informational` tier is
    written `info` in `data-tier` and in the card, dot and badge classes, because the template's
    CSS and JS key off `info`; the visible text keeps the full name. Each card carries four
    badges in `vuln-meta` (plus a status badge by the title, below): a `badge-sev` showing the
    severity tier as text (`CRITICAL`/`HIGH`/…, from `severity.overall` — this is what keeps the
    severity readable once colour is gone, e.g. printed in greyscale), a `badge-cwe` showing `cwe`
    (`—` when null), a `badge-conf` showing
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
    `also_seen_at` as `vuln-location` pills and is omitted entirely when the array is empty;
    "Commit" (the first 7 characters of `commit`) and "Moved From" (`moved_from`) blocks appear only
    when the finding has that field; a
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
    `rejected[]` is empty, the section shows its `empty-state` text ("No candidates were rejected
    this run (`rejected` is empty).") instead of the card list — deliberately not the Markdown's
    sentence — and is **never omitted outright**: an absent section reads the same as "nothing to
    report" and "nobody looked," and those are different facts. `tests/test_render_report.py` pins
    the empty case.
  - **Coverage**: always rendered, never omitted (see "Coverage disclosure" below). A
    `mini-stat-grid` shows `chunks_completed`/`chunks_planned` and `files_examined`/
    `files_in_scope`; a "Lenses Run" line renders `coverage.lenses_run` comma-joined (same
    convention as the header's `{{TECH_STACK}}`); a "Lenses Skipped" block renders one `skip-item`
    per `coverage.lenses_skipped` entry, each showing both `lens` and `reason` — never the lens
    names alone, since the reason is what lets a reader tell a correctly-gated-off lens from a
    real coverage gap — or "No lenses were skipped." when there are none; a "Fact-Verification
    (S10)" block shows `<N> checked · <M> skipped (unchanged)`, defined under the S10 tile above;
    a "Truncation Notes" block renders one paragraph per `coverage.truncation_notes` entry
    verbatim, or "No truncation this run." when the array is empty.
  - **Since last run**: always rendered. A "Run Info" line states `run.mode` and `run.prior_runs`
    (as "none (first recorded run)" when empty, otherwise one "run `n` — `date` — `findings_count`
    confirmed" clause per entry), followed by a `mini-stat-grid` tallying this run's `findings[]`
    by `status` (new/carried/regressed counts), followed by a "No Longer Detected" block. The block
    lists each id in `run.apparently_fixed` as a `vuln-location` pill, then a paragraph with the
    coverage cross-reference: "Absence is not proof of a fix; a suffixed id (-2, -3, ...) may have
    been renumbered rather than fixed; read it against coverage: <completed>/<planned> planned
    chunks completed; lenses skipped: <lens names, comma-separated, or none>." With an empty list it
    reads "No prior-run findings are absent this run." A "Fixed This Run" block follows only when
    `run.fixed` is not empty: one paragraph per entry, its id as a pill, then title and reason. The
    renderer never diffs ids: the end of `s10` fills `run.apparently_fixed` from run history (`cross-run.md`),
    so the block restates a field `findings.json` already holds.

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
dropped from either. The renderer always writes both: section 6 (Coverage) of the Markdown and
the HTML template's dedicated Coverage section (see above). Silent truncation reads as full
coverage: a reader with no visibility into a gated-off lens or a dropped chunk has no way to tell
a clean bill of health from a review that never looked. This is not a hypothetical: an earlier
revision of the HTML template had no Coverage slot at all, so a run with several lenses gated off
rendered a dashboard indistinguishable from one where every lens ran — the two `vulnerable-app`
fixtures (8 lenses skipped in both runs) are the regression check for this.
