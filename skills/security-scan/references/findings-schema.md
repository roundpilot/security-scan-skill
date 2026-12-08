# `findings.json` reference

Every `skills/security-scan/...`-rooted path in this document (e.g. `skills/security-scan/assets/finding_id.py`) resolves from wherever the skill is installed, such as `~/.claude/skills/security-scan/...` — not from this literal repo layout.

## Purpose

This document is the pipeline's source of truth for the shape and meaning of `findings.json` — read it before assembling the document in s9, not just when something goes wrong. Every later stage defers to what is written here rather than to any prior understanding of the format: s10 corrects fields named here, and s11 renders the Markdown/HTML report by running `assets/render_report.py` (it renders those two only; the agent writes any PoC page from the PoC template), all purely from the verified `findings.json`, so no fact may appear in a rendered artifact that is not present here. This file and `assets/findings.schema.json` are required to describe the same set of fields; `tests/check_docs_match_schema.py` enforces that mechanically, failing whenever a schema property has no matching backticked mention below.

## Top-level shape

`findings.json` is a single JSON object with exactly seven top-level keys. Every one of them is required, and — like every object at every level of this schema — no other key is allowed (`additionalProperties: false` everywhere). Every field below is required, except those marked optional (new in schema 1.2): they are absent unless the section says when they appear. A 1.1 document stays valid; where a 1.2 document must carry a new field, the validator requires it when `schema_version` is `"1.2"`.

```json
{
  "schema_version": "1.2",
  "run": { ... },
  "findings": [ ... ],
  "rejected": [ ... ],
  "chains": [ ... ],
  "positive_controls": [ ... ],
  "coverage": { ... }
}
```

- `schema_version` — string, `"1.2"` for new documents; `"1.1"` documents still validate. The validator rejects any value not in the schema's known-versions list.
- `run` — one object describing this scan invocation. See `run` below.
- `findings` — array of confirmed true-positive findings. See `findings[]` below.
- `rejected` — array: the audit trail of findings that were considered and turned down. See `rejected[]` below.
- `chains` — array of exploit chains linking multiple findings together. See `chains[]` below.
- `positive_controls` — array of security controls observed to be working correctly. See `positive_controls[]` below.
- `coverage` — one object recording what was actually scanned. See `coverage` below.

## `run`

One `run` object per scan invocation.

| Field | Type | Notes |
|---|---|---|
| `id` | string | `<repo-slug>-run-<n>` |
| `n` | int | run number, 1-based |
| `target_path` | string | absolute, forward slashes |
| `repo_slug` | string | stable slug identifying the repo across runs |
| `commit` | string or null | `git rev-parse HEAD`, null if not a repo |
| `dirty` | bool | working tree had uncommitted changes, untracked files included (the `git status` in `cross-run.md` lists anything; edits inside a submodule's own files are not counted), ignoring the skill's own `<target-repo>/security-scan/` output directory; `true` outside git (unknown counts as changed) |
| `date` | string | ISO 8601 beginning `YYYY-MM-DD`; the renderer exits 1 otherwise |
| `file_count` | int | files in scope after exclusions |
| `tech_stack` | string[] | from s1 |
| `mode` | enum | `additive`, `fresh` or `incremental` |
| `prior_runs` | object[] | one entry per earlier run |
| `fixed` | object[] | required in 1.2: findings a fix-check confirmed fixed, each `{id, title, reason}` (the prior finding's `id` and `title`, the fix-check's `reason`); `[]` when no fix-check ran |
| `apparently_fixed` | string[] | every known-confirmed id (see `cross-run.md`) absent from this run's `findings[]`; filled after s10, immediately before the final validation, so s10 rejections and id recomputes are reflected; s11 renders it as "No longer detected"; `[]` when there are none |

Each entry in `prior_runs` is its own object with three required fields: `n` (that prior run's number), `date` (that run's date), and `findings_count` (how many confirmed findings it had). These reuse two of the same field names as the outer `run` object but describe a different, earlier run each time.

## `findings[]`

One entry per confirmed true positive. Every field below is required, except those marked optional.

| Field | Type | Notes |
|---|---|---|
| `id` | string | 16 hex chars, plus an optional collision suffix; see **Deriving `id`** below |
| `title` | string | under 12 words |
| `vuln_class` | string | closed enum, display/grouping only — **not** one of the `id` derivation inputs, see **Deriving `id`** below. One of `injection`, `unsafe-deserialization`, `race-condition`, `logic-flaw`, `info-leak`, `heap-overflow`, `use-after-free`, `format-string`, `integer-overflow`, `path-traversal`, `hardcoded-credential`, `weak-crypto`, `broken-access-control`, `auth-bypass`, `xss`, `ssrf`, `xxe`, `csrf`, `open-redirect`, `misconfiguration`, `dos`, `other` |
| `cwe` | string or null | single most-specific CWE, e.g. `CWE-79`; must match `^CWE-[0-9]+$` or be `null` — never the literal string `-` (see **Deriving `id`**, which uses `-` only as a command-line placeholder) |
| `severity` | object | `{likelihood, impact, overall}` — three enum sub-fields, detailed below |
| `cvss_vector` | string | CVSS 3.1 base vector, e.g. `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`; grammar below |
| `confidence` | object | `{score, reason}` — detailed below |
| `file` | string | repo-relative, forward slashes |
| `cited_file_hashes` | object[] | one `{path, sha256}` per file the finding cites; hash rule and producer under **`cited_file_hashes`** below |
| `line_start` | int | 1-based |
| `line_end` | int | 1-based |
| `source_ref` | string | `path:line` where untrusted input enters |
| `sink_ref` | string | `path:line` where it is used unsafely |
| `sink_symbol` | string | non-empty; the s4 record's symbol `id` was derived from, copied verbatim at s9; an s10 correction overwrites it, then `id` is recomputed; see **Deriving `id`** below |
| `intended_behavior` | string | what the code is *supposed* to do |
| `root_cause` | string | the defect itself, one sentence |
| `description` | string | input-to-bug data-flow explanation |
| `impact` | string | 2–3 plain-language sentences — the finding's own top-level field, distinct from `severity`'s `impact` sub-field above (same name, nested one level deeper, different type) |
| `exploit_scenario` | string | max 5 sentences, specific input then specific effect |
| `preconditions` | string[] | |
| `recommendation` | string | security property + specific location + change |
| `code_snippet` | string | the vulnerable lines, a credential value replaced by `[REDACTED]` |
| `also_seen_at` | string[] | `path:line` locations collapsed into this finding by s7 dedup |
| `lens` | string | which lens or chunk produced it |
| `threat_ids` | string[] | T-ids from s2 this finding realises |
| `verification` | object | `{verdict, verified_by, corrections}` — detailed below |
| `first_seen_run` | int | run N where this id first appeared confirmed |
| `status` | enum | `new`, `carried`, `regressed` — semantics below |
| `commit` | string | optional: 40 lowercase hex; the finding is pinned to this git commit, for a secret found only in history. `cited_file_hashes` hash `git cat-file blob <commit>:<file>`, and `check_snippets_match_source.py` reads the lines from that blob, so the file may be gone at HEAD. Produce the hash with `file_hash.py --commit <commit> <target> <path>` |
| `secret_hash8` | string | 8 lowercase hex; required whenever `commit` is present: the first 8 hex of the secret's hash, so the value itself is never written |
| `fix_check` | object | optional: the latest fix-check result, `{verdict, run, overridden, reason}` — detailed below |
| `moved_from` | string | optional: the id the finding had before its file or symbol moved |

**`severity`** has three required sub-fields, each its own enum:
- `likelihood` — one of `low`, `medium`, `high`
- `impact` — one of `low`, `medium`, `high`, `critical`
- `overall` — one of `informational`, `low`, `medium`, `high`, `critical`

**`fix_check`** has four required sub-fields:
- `verdict` — one of `fixed`, `still-present`, `gap`, `inconclusive`
- `run` — int, the run number that made the check
- `overridden` — bool, true when the fix-check said `fixed` but an s4 re-find of the same id was confirmed by s6, so the finding stayed open
- `reason` — string

**`confidence`** has two required sub-fields:
- `score` — number, `0.0`–`1.0`
- `reason` — string explaining the score (free text)

**`verification`** has three required sub-fields:
- `verdict` — enum with exactly one legal value today, `TRUE_POSITIVE`. Findings that don't reach that verdict belong in `rejected[]` with a `reason_code`, not in `findings[]` under a different verdict.
- `verified_by` — string[], e.g. `["s6","s10"]`. It is a history across runs, so a whole-restored record may already carry earlier runs' entries, an earlier `"s10-skipped-unchanged"` included. A finding s10 skipped as unchanged (only a whole restore in an unchanged tree, or with unchanged cited and boundary files in `incremental` mode, `cross-run.md`) keeps its prior entries and carries `"s10-skipped-unchanged"` (added once, if absent); any other whole restore (one s10 examines because the tree may have changed, a pre-check violation or a failed pre-check) keeps its prior entries and gains `"s10"`, unless an s10 correction voids the restore (`references/orchestrator-rules.md`), when it holds only this run's entries; every other finding's `verified_by` holds only this run's entries.
- `corrections` — object[], one entry per correction s10 made to this finding, each `{field, was, now, stage}`: `field` names which finding field was corrected; `was` and `now` hold that field's value before and after (either can be any JSON type, matching whatever the corrected field's own type is); `stage` names which stage made the correction, e.g. `s10`.

**CVSS vector grammar** (applies to every `cvss_vector` field in this document — `findings[]`, `rejected[]`, and `chains[]` alike): `CVSS:3.1/AV:{N,A,L,P}/AC:{L,H}/PR:{N,L,H}/UI:{N,R}/S:{U,C}/C:{N,L,H}/I:{N,L,H}/A:{N,L,H}` — metrics in exactly that order, each a single uppercase letter from its allowed set. The validator enforces this by regex; reordered, lowercased, or spelled-out metrics fail.

**`source_ref`/`sink_ref` grammar**: `path:line`, enforced by the pattern `^[^:]+:[0-9]+$` — a non-empty path containing no colon, followed by a literal `:` and a 1-based line number. Notably, the path portion may not itself contain a colon.

**`cited_file_hashes`** is an array of objects, not a map keyed by path. Each entry has two required sub-fields: `path` (repo-relative with forward slashes, as in `file`) and `sha256` (64 lowercase hex characters). There is one entry for each file the finding cites: its `file`, the path part of `source_ref` and of `sink_ref`, and the path part of every `also_seen_at` entry. The hash is the SHA-256 of the file's bytes after line-ending normalisation (`\r\n` becomes `\n`, then each remaining lone `\r` becomes `\n`), so a CRLF checkout and an LF checkout hash alike. The hashes are produced only by `assets/file_hash.py`; never compute one by hand, because a language model cannot do it reliably:

```bash
python -I skills/security-scan/assets/file_hash.py <target> <path> [<path> ...]
```

It prints `<path>`, a tab, then the hash, one line per path (on Windows each line ends in CRLF: strip a trailing CR), and exits 2 with empty stdout when a path is missing or outside `<target>`. The validator rejects a finding whose entries include no `path` equal to its `file`. In a later run, `file_hash.py --compare` (see `cross-run.md`) reads these hashes to decide whether s10 may skip the finding.

**`status` semantics:** `new` = first seen this run, and `first_seen_run` equals `run.n`. `carried` = confirmed in a prior run and still present. `regressed` = was absent in the immediately previous run but confirmed in one before that, and is present again now. In `fresh` mode every finding is `new` with `first_seen_run` = `run.n`, and `run.apparently_fixed` is `[]` (fresh mode ignores history).

There is deliberately no `fixed` status. A finding that is no longer present is simply absent from `findings[]`; the "apparently fixed" list is recorded in `run.apparently_fixed` after s10 (see the `run` table), and s11 renders that list rather than computing it.

## `rejected[]`

The audit trail: findings that were considered and turned down, with the reasoning kept rather than discarded.

| Field | Type | Notes |
|---|---|---|
| `id` | string | same derivation as `findings[].id` — see **Deriving `id`** |
| `title` | string | |
| `file` | string | |
| `line_start` | int | |
| `reason_code` | enum | `FALSE_POSITIVE`, `TEST_PATH`, `LOW_CONFIDENCE`, `DUPLICATE_OF`, `HALLUCINATED_REF` |
| `reason` | string | prose |
| `rejected_at_stage` | enum | `s5`, `s6`, `s10` |
| `duplicate_of` | string or null | required (non-null) when `reason_code` is `DUPLICATE_OF`; otherwise expected null |
| `cvss_vector` | string or null | s6 scores even on `FALSE_POSITIVE`; grammar as above |
| `sink_ref` | string | optional: the rejected report's `sink_ref`, grammar as above; s6 and s10 `FALSE_POSITIVE` rejections carry it |
| `cited_file_hashes` | object[] | optional: as on `findings[]`, for the files the rejected report cites; s6 and s10 `FALSE_POSITIVE` rejections carry it, so `cross-run.md` can settle a contested id |

**`duplicate_of` resolution:** it must resolve against an id in the union of `findings[]` and `rejected[]` — not `findings[]` alone — and it must never equal this rejection's own `id`. The union matters because dedup (s7) runs before adversarial verification and fact-check (s6/s10): a finding can be collapsed as a duplicate at dedup time, and its canonical twin can subsequently be rejected at verification time, moving that twin's id from `findings[]` into `rejected[]` out from under the pointer. A document written against the older "must point into `findings[]` only" reading will be rejected by the validator's cross-checks.

## `chains[]`

One entry per exploit chain linking multiple findings into a single narrative.

- `id` — string, its own derivation from the chain's ordered `steps` — **not** the same three-input derivation as `findings[]`/`rejected[]`; see **Deriving `id`** below
- `title` — string
- `steps` — string[], ordered; every entry must resolve to an id in `findings[]` **only** — not the `findings[]`/`rejected[]` union that `duplicate_of` uses above; a chain step must reference a live confirmed finding
- `severity` — a single enum string (`informational`, `low`, `medium`, `high`, `critical`), unlike the per-finding `severity`, which is an object
- `cvss_vector` — string, grammar as in `findings[]` above
- `blocking_controls` — string[], controls that would block or mitigate the chain
- `narrative` — string, the chain's story end to end
- `poc_generated` — bool, whether a proof-of-concept was produced
- `poc_path` — string or null; null when `poc_generated` is false

## `positive_controls[]`

One entry per security control observed to be working correctly — the report is not only a list of problems.

- `title` — string
- `description` — string
- `file_refs` — string[], where the control is implemented

## `coverage`

One object recording what was actually scanned. Silent truncation reads as full coverage unless something says otherwise; if a lens was gated off or a chunk was dropped, this object — and therefore the report — must say so.

- `chunks_planned` — int
- `chunks_completed` — int; the validator additionally rejects any document where this exceeds `chunks_planned` — a rule enforced in code, not expressible in the static JSON Schema alone
- `lenses_run` — string[]
- `lenses_skipped` — object[], `{lens, reason}` per skipped lens
- `files_in_scope` — int
- `files_examined` — int; distinct in-scope files this run's s4 agents read, from `ledger-totals.json`
- `truncation_notes` — string[]; besides the orchestrator's, the assembler adds one per s5 collision suffix, one per s4 reply whose `held_back` is not empty (`s4: held back: <tally>`), and one each for failed s4, s6 and fix-check agents
- `deep_dived_total` — int or null; required in 1.2; attack-surface files deep-dived at their current hash across runs, from the `ledger-totals.json` that `ledger.py update` writes (`orchestrator-rules.md`); null without it
- `attack_surface_total` — int or null; required in 1.2; attack-surface files in scope (the coverage denominator), from the same file; null without it
- `stage_counts` — object, `{raw, filtered, verified, deduped, s10_skipped_unchanged}`, each a non-negative int: `raw` is the finding count s4 produced before any filtering, `filtered` is how many survived s5 pre-filter, `verified` is how many survived s6, counting records restored whole at s5 as survivors, and `deduped` is the count remaining after s7 dedup — the same total s9 packages into `findings[]` (s8 only connects findings into chains, it doesn't add or remove any, and s10 fact-verification runs after this document is assembled, so `deduped` doesn't reflect it). `s10_skipped_unchanged` is how many carried findings s10 skipped because `file_hash.py --compare` did not list them and the tree was unchanged, or, in `incremental` mode, no boundary file changed (see `cross-run.md`); s9 writes `0` and s10 sets the real count. It cannot exceed the number of entries in `findings[]`; the renderer exits 1 when it does. The first four are the source `report-template.html`'s `{{RAW_FINDINGS}}`, `{{FILTERED_COUNT}}`, `{{VERIFIED_COUNT}}`, and `{{DEDUPED_COUNT}}` placeholders render, and `s10_skipped_unchanged` is the source of the S10 tile and the Coverage section's Fact-verification (s10) line — see `reporting.md`'s placeholder map.

## Deriving `id`

There are two id families in this document, with two different derivations. Neither is invented by hand — both are computed by the same script.

**`findings[]` and `rejected[]` share one derivation.** Each `id` is computed from three inputs: the finding's file path (repo-relative, forward slashes, lowercased), its `cwe` (empty when there is none), and its `sink_symbol`, which s4 supplies in every finding record (the record format is in `agents/s4.md`) and s9 stores in the finding's `sink_symbol` field. `sink_symbol` takes one form per construct, so the same finding yields the same symbol on every run: the innermost named function or method enclosing `sink_ref`, as its bare name (no class qualifier, no parameter list; a lambda or anonymous function takes the nearest named one); outside any function, the sink API as written at the call site, with its receiver (`Files.write`, `os.system`); for a constant or config entry that is not a call, the assigned name. Those three fields are length-prefixed and concatenated, hashed with SHA-256, and truncated to the first 16 hex characters. Length-prefixing — rather than a bare `|`-join — exists so a `|` character inside the path or sink symbol cannot forge a field boundary and silently merge two distinct findings into one id. Line numbers are deliberately excluded, which is what lets a finding survive the file around it being edited — the linchpin of cross-run matching. `rejected[]` entries use the identical derivation, so a finding rejected in one run and confirmed in a later one resolves to the same id.

**`vuln_class` is deliberately not one of the three inputs.** It is the schema's one editorial-judgment field: the enum has no bucket for several common bug classes and, even where it does, two buckets can both plausibly fit the same defect (a path-traversal read that discloses a secret could reasonably be filed as `info-leak`, `path-traversal`, or `other`). Hashing a field a defensible relabeling can legitimately change would make the id unstable — the same unchanged defect would then surface simultaneously as a new finding under the new label and as apparently-fixed under the old one. `path` and the sink symbol are facts about the code; the CWE choice can vary for one defect, and `cross-run.md` §`s5` pins it to the known-confirmed record's. Excluding `vuln_class` is what keeps the id stable across relabeling, with one limit: the pin needs an equal `vuln_class` and an identical `sink_ref`, so a relabel that changes `cwe` together with either of them mints a new id and relies on `s7` to collapse it; `vuln_class` stays in the schema as a display/grouping field.

```bash
python -I skills/security-scan/assets/finding_id.py <path> <cwe|-> <sink_symbol>
```

Pass `-` for the `<cwe|->` argument when the finding has no CWE — the script treats `-`, an empty string, and no value identically. The `cwe` field actually written into `findings.json` must still be a real `CWE-<digits>` string or JSON `null`, never the literal `-`; that placeholder exists only for this command line.

**`chains[]` has its own, unrelated derivation.** A chain aggregates several findings — potentially spanning different files, `vuln_class`es, and sinks — so there is no single finding to pull the three inputs above from. A chain's identity is instead the ordered sequence of `steps` (finding ids) it comprises: two runs that rediscover the same findings in the same order describe the same chain and must produce the same chain id, which is what lets a chain carry across runs the way a finding does. Each step id is length-prefixed with the identical discipline used above, the encoded sequence is concatenated, and the result is prefixed with the literal domain separator `chain:` before hashing with SHA-256 and truncating to 16 hex characters. The `chain:` prefix guarantees a chain id can never collide with a finding/rejected id, even one that would otherwise length-prefix-encode to the exact same bytes — without it, a chain whose steps happen to encode identically to some finding's three fields would hash to that finding's id, since `finding_id` has no such prefix of its own. **Order is significant**: reordering a chain's `steps` produces a different id — this is correct, not a defect, because a chain's steps are an ordered attack sequence, not a set.

```bash
python -I skills/security-scan/assets/finding_id.py --chain <step_id> [<step_id> ...]
```

**Do not compute either hash yourself.** A language model cannot compute SHA-256 reliably by hand, and a wrong-but-plausible-looking id is worse than an obviously missing one — it silently breaks cross-run matching instead of failing loudly. Always run the script, for both finding ids and chain ids.

The result of either form is 16 lowercase hex characters, optionally followed by a collision suffix (`-2`, `-3`, ...) — the schema enforces the pattern `^[0-9a-f]{16}(-[0-9]+)?$` for every `id` in this document, `chains[]` included. Ids must be unique across `findings[]` and `rejected[]` combined *within a single run*; when distinct candidates derive the same id, as same-function siblings with one CWE do, s5 (where ids are derived) orders its survivors that share it, including any later rejected at s6 or s10, by `sink_ref` line, ties keeping s4 record order: the first keeps the bare id and the next get `-2`, `-3`, ... in that order, and s9 keeps the s5 suffixes. s5's own rejections, `DUPLICATE_OF` included, are numbered at s9 after every survivor, in s4 record order, each taking the first id of that sequence still free; a `DUPLICATE_OF` entry never takes the id of the candidate it duplicates. s5 records each suffix it gives in `coverage.truncation_notes` (`s5: collision suffix <id>`). An id recomputed at s10 that lands on an id already held in `findings[]` or `rejected[]` takes the next free suffix of that base, after every existing holder, and is recorded in `coverage.truncation_notes`; chains that cite it are updated as s10 already requires. A suffix ranks only that run's candidates, so it can shift between runs; `cross-run.md` §`s5` therefore inherits a prior verdict only for an identical `sink_ref` in unchanged files. `chains[]` ids occupy a separate namespace from `findings[]`/`rejected[]` — the `chain:` domain separator makes a cross-family collision structurally impossible — so they are not part of that combined-uniqueness check. A repeated `findings[]`/`rejected[]` id across different runs is the intended signal, not a collision — it is how a finding is recognized as `carried` or `regressed`. A repeated `chains[]` id across runs is the analogous signal for a chain — the same ordered step sequence was rediscovered — even though `chains[]` carries no `status` field of its own to record that fact.

## Validating

Before a run is considered finished, validate the assembled document against the schema:

```bash
python -I skills/security-scan/assets/validate_findings.py <output-dir>/findings.json
```

Exit codes:
- **0** — valid. Prints `OK: N finding(s), M rejected`.
- **1** — schema or cross-check violations. Prints one `<json-pointer>: <message>` line per violation, then a count. Nothing in the document may be trusted until this is 0.
- **2** — execution error: bad usage, the file doesn't exist, or it isn't valid JSON. Printed to stderr.

The validator checks more than the static shape in `findings.schema.json`. It also cross-checks, across the whole document:
- every `id` is unique across `findings[]` and `rejected[]` combined,
- every `chains[].steps` entry resolves to a live id in `findings[]`,
- every `duplicate_of` resolves within the `findings[]`/`rejected[]` union and never equals its own rejection's `id`,
- every finding's `cited_file_hashes` includes an entry whose `path` is that finding's `file`,
- every finding's `id`, collision suffix stripped, recomputes from its `file`, `cwe` and `sink_symbol`,
- `coverage.chunks_completed` does not exceed `coverage.chunks_planned`,
- every finding with a `commit` has a `secret_hash8`,
- in a `"1.2"` document, `run.fixed`, `coverage.deep_dived_total` and `coverage.attack_surface_total` are present,
- `schema_version` is one of the schema's known versions.

None of these cross-document rules can be expressed in static JSON Schema alone; they only run inside `validate_findings.py`, so running it — not just eyeballing the JSON against the tables above — is the only way to know a `findings.json` is actually acceptable.
