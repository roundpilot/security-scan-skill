# Orchestrator rules — dispatching and applying the s4, s6 and s10 briefs

*Modified from [visa/visa-vulnerability-agentic-harness](https://github.com/visa/visa-vulnerability-agentic-harness) (Apache License 2.0, Copyright 2026 Visa, Inc.). See NOTICE for details.*

Every `skills/security-scan/...`-rooted path below (e.g. `skills/security-scan/assets/finding_id.py`) resolves from wherever the skill is installed, such as `~/.claude/skills/security-scan/...` — not from this literal repo layout.

The s4, s6 and s10 briefs are `agents/s4.md`, `agents/s6.md` and `agents/s10.md` at the plugin root.
Point each `Agent` you spawn for s4, s6 or s10 at its brief file by path, telling it to read the file
in full before anything else and apply it verbatim, never paraphrased, and to reply `BRIEF NOT READ`
and stop if it cannot read the brief, lens or hints path it was pointed at (any other failed Read is
evidence for its task, not a reason to stop) — the briefs are the accumulated false-positive-suppression
logic of the whole methodology. Paraphrasing them tends to quietly drop the precision they exist to
add. Every dispatch includes the absolute target root, and repo-relative paths in the records resolve
against it.

The orchestrator fixes the path and re-dispatches once. After a second `BRIEF NOT READ`: an
**s4** chunk or sweep is recorded in `coverage` as not examined (a chunk is left out of
`chunks_completed`, a sweep's lens moves from `lenses_run` to `lenses_skipped`); an **s6**
candidate is verified inline, which s6 allows; an **s10** dispatch stops the scan before s11
and is reported to the user, because s10 never runs inline and the s10 stage as a whole is never skipped. Nothing is
rendered from a document with unchecked findings.

**Applying the verdict:**

For a group, every id sent needs exactly one block of its own; re-dispatch, alone, any id whose
block is missing, repeated or shared, and apply nothing for it until its own block arrives.

On every finding it processes and does not move to `rejected[]` — that is, on
both `VERIFIED` and `CORRECTED` — append `"s10"` to the finding's
`verification.verified_by` array. That array is the only record that this
stage ever looked at the finding, so it is never skipped.

- `VERIFIED` — append `"s10"` to `verification.verified_by` as above; nothing
  else about the finding changes.
- `CORRECTED` — for each `CORRECTED:` line, append one `{field, was, now, stage:
  "s10"}` entry to the finding's `verification.corrections[]` array (`was` and `now`
  hold that field's value before and after the fix), overwrite the field itself
  with the corrected value, and append `"s10"` to `verification.verified_by` as
  above. The finding stays in `findings[]`. A correction never writes a credential
  value back into a field (`was`/`now` included); keep `[REDACTED]`.
  A corrected `sink_symbol` uses the form
  `skills/security-scan/references/findings-schema.md`, Deriving `id`, defines. If
  any `CORRECTED:` line changed `file`, `cwe`, or `sink_symbol` — the three inputs the
  finding's `id` is derived from, see
  `skills/security-scan/references/findings-schema.md` — recompute `id` by
  running `skills/security-scan/assets/finding_id.py` with the corrected values
  and overwrite the finding's `id` with the result (an id already held takes
  a suffix per that file's collision rule). A `CORRECTED:` line that
  changes only `vuln_class` does not change `id` — `vuln_class` is a
  display/grouping field, deliberately not one of the three id inputs. Never
  compute the hash by hand: a wrong-but-plausible-looking id fails silently
  instead of loudly. A changed `id` here is the correct outcome, not a defect —
  the old id was derived from a file, CWE, or enclosing symbol that has just
  been shown to be wrong, so the id must move with the correction or cross-run
  `carried`/`regressed` matching silently breaks. After a recompute, set `status`
  and `first_seen_run` for the new id as s5 would (`cross-run.md` §`s5`, case 2's
  history rules; an id that is not known-confirmed is `new` with this run's `n`),
  and recompute `run.apparently_fixed` (`cross-run.md` §`s11`). A `CORRECTED:` to
  `file`, `sink_ref`, `cwe` or `sink_symbol` on a record restored whole
  this run voids the restore: apply its s10 corrections (id recompute included),
  then send the corrected record to a fresh s6; it inherits nothing (`cross-run.md`
  §`s5`, case 2), and a `FALSE_POSITIVE` there moves it to `rejected[]` with
  `rejected_at_stage: "s6"`.
- `REJECTED` — move the finding out of `findings[]` and into `rejected[]` with
  `rejected_at_stage: "s10"`, `reason` set to the agent's `<reason>` text,
  `duplicate_of` set to `null` (s10 never assigns `reason_code: DUPLICATE_OF`,
  and the schema expects `duplicate_of` null for every other reason code), and
  `cvss_vector` carried over unchanged from the finding being rejected. Set
  `reason_code` to `HALLUCINATED_REF` when the citation itself is bad — a file,
  line, or symbol that doesn't exist as described — and to `FALSE_POSITIVE`
  when the citation checks out but the finding's factual description of the
  code is wrong some other way: the code does not do what the finding says it
  does. `FALSE_POSITIVE` at s10 is never a verdict that the bug isn't
  exploitable — that question is stage 6's, and it was already answered before
  this finding reached you. If fact-checking turns up evidence bearing on
  exploitability, put it in `reason`; do not use it to overturn s6's verdict.

Re-run the schema validator
(`python skills/security-scan/assets/validate_findings.py <output-dir>/findings.json`)
after applying any `CORRECTED` or `REJECTED` result, before treating `findings.json`
as final.
