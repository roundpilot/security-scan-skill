# Cross-run memory reference

Every `skills/security-scan/...`-rooted path below (e.g. `skills/security-scan/assets/finding_id.py`) resolves from this skill's base directory (the plugin's `skills/security-scan` folder) — not from this literal repo layout.

## Purpose

The pipeline runs against the same repository repeatedly over time, and each run should build
on the last one rather than repeat it: skip what an earlier run already confirmed, spend effort
where earlier runs didn't look, and settle findings earlier runs disagreed about. This document
is what `s0`, `s3`, `s5`, `s10`, and `s11` read to make that work — `s0` resolves run context and
loads history at the very start of a scan, `s3` uses history to rank and target chunks, `s5` uses
it to decide what to carry forward instead of re-verifying, the end of `s10` uses it to fill
`run.apparently_fixed`, and `s11` renders that list in the "Since last run" section and persists
this run's own memory for the next one.

It assumes `findings-schema.md`'s treatment of the `findings.json` contract — this file only
restates the parts of that contract cross-run memory specifically depends on (`run.mode`,
`run.prior_runs`, `run.apparently_fixed`, `findings[].verification.verdict`,
`findings[].cited_file_hashes`, `rejected[].reason_code`, `coverage`), and
adds the machine-state layer that lives outside `findings.json` entirely: `runs.json` and the
per-run `findings.json` snapshots it indexes.

## Storage layout

Human-facing artifacts — the Markdown report, HTML dashboard, PoC pages — stay exactly where
they are today, inside the target repository. Machine state that the pipeline reads back on a
later run lives user-level, outside the target repository entirely:

```
<target-repo>/security-scan/                 <- unchanged: MD, HTML, PoC, findings.json
~/.claude/security-scan/<repo-slug>/
    runs.json
    run-1/findings.json
    run-2/findings.json
    ledger.json                              <- coverage ledger (assets/ledger.py)
    survey-map.md, threat-model.md, boundary-files.json   <- s1-s2 state an incremental run reuses
    work/run-3/                              <- this run's work directory (scan-prep.json, agents/, s5.json, ...)
~/.claude/security-scan/active-run.json      <- marker while a scan runs (orchestrator-rules.md)
```

Keeping machine state outside the target repo means it survives regardless of what happens to
`<target-repo>/security-scan/` (deleted, gitignored, never committed) and doesn't put pipeline
internals into a repository its owners didn't ask to have them in. Each run gets its own
numbered directory holding that run's complete, verified `findings.json`; `runs.json` is the
index across all of them for this one repository.

`s0` reads this tree at the start of every run. `s11` writes to it at the end of every run, in
every mode: it copies this run's finished `findings.json` into a new `run-N/` directory, copies
`ledger.json` from `<work-dir>/ledger/` and `survey-map.md`, `threat-model.md` and
`boundary-files.json` from `<work-dir>` into `<memory-dir>`, and then appends this run's summary to
`runs.json`:

```bash
python -I -c "import os,shutil,sys;os.makedirs(sys.argv[2],exist_ok=True);[shutil.copy(os.path.join(sys.argv[1],n),sys.argv[2]) for n in sys.argv[3:] if os.path.exists(os.path.join(sys.argv[1],n))]" "<from-dir>" "<to-dir>" <name> [<name> ...]
```

The state files hold no source text and no credential value: `survey-map.md` is s1's map (3 KB or
less), `threat-model.md` is s2's result (system context, assets, trust boundaries, each threat with
its T-id, and the repo kinds; 8 KB or less), and `boundary-files.json` is s1's list.

That copy command (it skips a name its source folder lacks) serves every copy in this file. In
between, only this run's `work/run-<n>/` is written (by the scripts, the capture hook and the
orchestrator's stage files, credentials masked), so a scan that stops before `s11` leaves no
coverage credit or state behind; `s5` reads every prior `findings.json` for the carry-forward below.

## Deriving `repo-slug`

`repo-slug` identifies one target repository's memory directory. It is:

```
<basename lowercased, non-alphanumeric characters replaced 1:1 by "-">-<sha256(abspath)[:8]>
```

The hash suffix exists so two different repositories that happen to share a basename (`~/work/api`
and `~/side-projects/api`) do not collide on the same memory directory and silently mix each
other's run history.

The basename half is plain text substitution, not a hash — safe to reason about by hand. Each
non-alphanumeric character becomes exactly one `-` (no collapsing of runs of them): the basename
`My Cool App!` lowercases to `my cool app!`, and replacing each of its three non-alphanumeric
characters (two spaces, one `!`) one for one gives `my-cool-app-`.

The hash input is one canonical form of the target path, and `run.target_path` stores the same
string: the resolved absolute path with forward slashes and no trailing slash, on Windows in the
drive-letter form (`C:/...`, never `/c/...`) with the on-disk case, whatever shell ran it or case
the user typed. Produce it with:

```bash
python -I -c "import os,sys;print(os.path.realpath(sys.argv[1]).replace(chr(92),'/'))" "<target-path>"
```

The hash half is not something to reason about by hand — compute it from that string:

```bash
python -I -c "import hashlib,sys;print(hashlib.sha256(sys.argv[1].encode()).hexdigest()[:8])" "<run.target_path>"
```

Worked example, run for real against `C:/dev/demo`:

```
$ python -I -c "import hashlib,sys;print(hashlib.sha256(sys.argv[1].encode()).hexdigest()[:8])" "C:/dev/demo"
f116a647
```

so `repo-slug` for that target is `demo-f116a647` (basename `demo` needs no character
substitution). The memory directory for that target is
`~/.claude/security-scan/demo-f116a647/`.

## `runs.json`

One `runs.json` per `repo-slug`, holding the full run history for that repository:

```json
{
  "schema_version": "1.2",
  "target_path": "...",
  "runs": [
    {
      "n": 1,
      "date": "...",
      "commit": "...",
      "findings": 3,
      "rejected": 11,
      "lenses_run": ["logic-bug", "access-control", "..."]
    }
  ]
}
```

**Don't confuse this shape with `findings.json`'s own `run.prior_runs`.** They describe the same
underlying history but are not the same shape, and they live in different files:
`runs.json.runs[]` (this file, user-level, one array entry per run with six fields —
`n`/`date`/`commit`/`findings`/`rejected`/`lenses_run`) is the full machine-state index;
`findings.json`'s `run.prior_runs` (inside each run's own emitted document, see
`findings-schema.md`) is a lighter three-field summary (`n`/`date`/`findings_count`) carried
along for portability so a single `findings.json` is self-describing without needing
`runs.json` alongside it. Writing one file's shape into the other will pass neither schema.

`s0` reads `runs.json` to find every prior run number and assigns this run `n` = one more than
the highest prior `n` (or `1` if `runs.json` doesn't exist yet — first run against this target).
`s11` is what appends to it, once per run, after that run's `findings.json` is finished and
validated.

## What `s0` derives from run history

**Git-config check.** `assets/scan_prep.py` runs it before any other git command in the target:
`git -C <target-repo> config --list --show-scope` (reading config runs nothing). If a `local` or
`worktree` entry sets `core.fsmonitor`, `core.pager`, `diff.external`, `gpg.program`, or any
`filter.*`, `diff.*.textconv`, `diff.*.command`, `gpg.*.program` or `hook.*` key, it writes
nothing, prints one `<scope> <key>` line each and exits 3: stop and ask the user, because those
make `git status` and `git log` run commands the repo chose. A fresh `git clone` never carries
them. It runs status as `git --no-optional-locks status --porcelain --ignore-submodules=dirty`,
so it never rewrites the index, fires no hook and never runs git inside a submodule, whose own
config this check does not read. The orchestrator runs no git command in the target itself.

`scan-prep.json` gives `s0` this run's `commit` (`git rev-parse HEAD`, null outside git) and
`dirty` (true when that status command lists anything outside `<target-repo>/security-scan/`,
untracked files included, and true outside git, since unknown counts as changed, so no `s10`
skip happens there), which go into `run.commit` and `run.dirty`; `s5` compares them with the
prior run's.

`s0` loads every prior `run-N/findings.json` under this target's memory directory and derives
three sets of finding ids. All three are scoped to *finding* ids only — chain continuity is a
separate, simpler mechanism, covered below.

| Set | Derivation | Consumed by |
|---|---|---|
| known-confirmed | ids with `verification.verdict == TRUE_POSITIVE` in `findings[]` of any prior run | `s3` (don't re-hunt), `s5` (carry forward), end of `s10` (`run.apparently_fixed`) |
| coverage gaps | union, across prior runs, of `coverage.lenses_skipped` entries and any lens in the skill's roster that never appears in a prior `coverage.lenses_run`, plus any prior run where `coverage.chunks_planned` exceeded `coverage.chunks_completed` | `s3` (weight chunk ranking toward these) |
| contested | ids that are `TRUE_POSITIVE` in `findings[]` of some prior run **and** appear in `rejected[]` of some prior run — same run or different run, either order, doesn't matter — less the settled ones (below) | `s3` (add a chunk to resolve each one definitively), `s5` (the contested exception) |

**Known-confirmed** is in practice "every id that has ever appeared in any prior run's
`findings[]`": `findings[].verification.verdict` has exactly one legal value today
(`TRUE_POSITIVE` — see `findings-schema.md`), so an id in `findings[]` at all already satisfies
the check. Stating the check explicitly rather than just unioning ids is what keeps this
derivation correct if a future schema version ever adds a second verdict value.

**Coverage gaps** is a candidate set, not a ready-made chunk list — `coverage` records counts and
named lenses, not a persisted identity for any individual chunk, so "chunks planned but not
completed" contributes a *shortfall signal* (this many chunks were dropped) rather than a
specific list of which files to resume. And `lenses_skipped` carries a `reason` alongside each
lens name specifically so a gap that's a real coverage hole (dropped for time/budget) can be told
apart from a lens that is *correctly* absent every run because this repository has no matching
surface (e.g. `iac` on a repo with no Terraform/Docker/k8s files) — re-targeting the latter every
run would waste a chunk on a lens that will keep gating itself off. Read the reason before turning
a gap into a chunk.

**Contested is always a subset of known-confirmed** — it cannot be otherwise, since qualifying as
contested requires a `TRUE_POSITIVE` appearance somewhere in history, which is precisely the
known-confirmed test. This overlap matters because `s3`'s two rules for these sets read as
opposites (don't re-hunt known-confirmed; do add a chunk for contested) and both apply to the
same id. The contested rule is the more specific one and wins: "don't re-hunt known-confirmed" is
the default for a known-confirmed id that is *not* also contested; a contested id is deliberately
re-examined precisely because its history disagrees. This precedence carries through to `s5` too
— see below.

**A contested id settles** after two consecutive prior runs that agree on it. A run counts only
when it holds the id as `TRUE_POSITIVE` in `findings[]`, or as a `FALSE_POSITIVE` rejection at
`s6` or `s10` that carries `cited_file_hashes` and `sink_ref`; an `s5` rejection never counts. Two
runs agree when both are confirmations or both are such rejections, with equal
`cited_file_hashes` and equal `sink_ref`. Consecutive means adjacent `run-N` directories: a run
between them that does not report the id breaks the pair. A settled id is contested again when a
later run reports it any other way, when a cited file has changed since (the later record's
`cited_file_hashes` no longer match `<target>` under `assets/file_hash.py`), and after a `fresh`
run: only a pair of runs after the latest `fresh` run settles it. Never settle an id by eye; `s0`
gets the contested set, one id per line, from:

```bash
python -I skills/security-scan/assets/prefilter.py --contested --history <memory-dir> --target <target> --mode <mode>
```

`duplicate_of` resolution is what keeps the contested set trustworthy in the first place.
`rejected[].duplicate_of` resolves against the union of `findings[]` and `rejected[]` ids — never
`findings[]` alone — and must never equal the rejection's own `id` (see `findings-schema.md`).
That union exists because dedup (`s7`) runs before the verification stages (`s6`/`s10`) reject: a
finding can be collapsed as a duplicate at dedup time, and its canonical twin can subsequently be
rejected at verification time, moving that twin's id from `findings[]` into `rejected[]` out from
under the pointer, within that same run. The contested set is the same shape playing out across
runs instead of within one: an id can be this run's confirmed canonical finding and a later run's
rejection, or the reverse. Resolving `duplicate_of` correctly within a run is part of what makes
an id's presence in `rejected[]` mean what it claims to mean, which is what the contested
derivation above depends on.

## How `s3`, `s5`, and `s11` use run history

### `s3` — chunk ranking

Consumes all three sets while building the hunting plan: don't spend a chunk re-proving a
known-confirmed id that isn't also contested; weight chunk ranking toward files/lenses/areas
named in the coverage-gaps set; add one explicit chunk per contested id, hypothesis "this
location has been called both a true and a false positive across runs — determine which, this
run, definitively."

The contested derivation decays only by settlement (above): an id that disagreed once stays
contested, and `s3` keeps allocating it a resolving chunk every run, until two consecutive runs
agree on it with its cited files unchanged; a cited-file change or a `fresh` run reopens it.

### `s5` — carry-forward

"Carry forward" does not mean `s5` injects a historical record into this run's `findings[]`
without anything happening this run — `s4` still has to produce a matching candidate first, from
whatever chunk actually covers that code (a chunk targeted at it, or an unrelated chunk that
happens to pass over the same file). What carry-forward can skip is the full `s6`
adversarial-verification pass for that candidate, and only when the prior verdict provably
describes this same sink in unchanged files (the first case below); every other known-confirmed
candidate inherits history, never a verdict.

`assets/file_hash.py --compare` decides that. Every finding in a schema 1.1 `findings.json` carries
`cited_file_hashes` (see `findings-schema.md`). `s5` is `assets/prefilter.py`, which runs the
comparison in process, once per scan, as `file_hash.py --compare <prior findings.json> <target>`
would:

```bash
python -I skills/security-scan/assets/prefilter.py <work-dir> --target <target> --history <memory-dir> --mode <mode>
```

`<prior findings.json>` is the highest-numbered `run-N/findings.json` under this target's memory
directory (`--history`); `<target>` is the repository root. The comparison lists every finding in
that document that is not provably unchanged. A finding counts as changed when it has no
`cited_file_hashes`, when any entry is malformed or its hash differs from the file's current hash
(or the file is gone), or when a file it cites — `file`, `source_ref`, `sink_ref` or
`also_seen_at` — has no entry.

A comparison that fails (an unreadable or invalid prior document, a missing `<target>`) treats
every carried finding as changed, which is the second case below. `--compare` is the only
comparison. Never compare files, line numbers, or hashes by eye. When it lists every finding in
the prior document, `prefilter.py` prints `compare: every prior finding changed; check --target`:
check that `<target>` is the absolute repository root and re-run once.

Every `s5` report, candidate or `DUPLICATE_OF` rejection, whose `file`, `sink_symbol`, `sink_ref`
and `vuln_class` equal a known-confirmed record's but whose `cwe` differs takes that record's
`cwe` and re-derives its id with `finding_id.py` (with the s5 suffix ordering,
`findings-schema.md`, Deriving `id`). Do this before the swap check below.

Run `finding_id.py` on each `DUPLICATE_OF` rejection made this run. If a rejection's own
unsuffixed hash equals an id in `<prior findings.json>`'s `findings[]` with its collision suffix
(`-2`, `-3`, ...) stripped, and that prior record's `sink_ref` equals the rejection's, and the
survivor it duplicates does not match that record in both id and `sink_ref`, swap them before applying the cases: the swapped-in report takes its own hash (with
the s5 suffix ordering, `findings-schema.md`, Deriving `id`), and the demoted report is numbered
at s9 as an s5 rejection.

A known-confirmed candidate takes exactly one of three cases. An id names a function, not a sink,
so only an identical `sink_ref` in unchanged files proves the prior verdict is about this sink; a
differing `sink_ref` costs a fresh verification, never a wrong verdict. This changes v1.0 on
purpose: there a carried finding in a changed file kept its old verdict; now it gets a fresh `s6`.

1. **Same sink, unchanged.** The candidate is not contested; its id is in that document's
   `findings[]`; that record's `sink_ref` equals the candidate's `sink_ref` exactly; `--compare` does **not** list
   the id; and the record's `verification.verified_by` contains `"s10"` or
   `"s10-skipped-unchanged"`. Restore the entire prior record — every field, with `status` set to
   `carried` — and nothing more, except that before it enters `findings[]` every credential
   value in it becomes `[REDACTED]` (`code_snippet`, `verification.corrections[].was` and
   `.now`, and any prose field that quotes one), so a record from a run made before the
   redaction rule stops leaking on its next carry-forward. `s6` is skipped. `s10` skips it,
   subject to the snippet pre-check, only when the target is also unchanged as a whole: the prior run's `run.commit`
   equals this run's and both runs have `dirty: false` (`findings-schema.md`; §Incremental mode
   replaces this test in `incremental` mode). Otherwise (no
   commit, a different one, or a dirty tree) the record is still restored whole and skips `s6`, as
   v1.0 did, but is not in the skip set and goes to `s10`: reachability and preconditions can
   change in files a finding does not cite (middleware, route registration), and `s10` is what
   re-checks them. `prefilter.py` writes the ids eligible for the skip to `s10-skip.json` in the
   work directory. The mechanical snippet check, `assets/check_snippets_match_source.py`, still
   runs on a restored record: a violation (`<id>: <field>: ...`) that names a skipped finding
   removes it from the skip set, and `s10` examines it like any other finding. Its
   `--write-bundles` run (`--skip-ids`, `--restored`) applies that and leaves every other
   skip-listed finding out of the `s10` bundles. Proceed only on its exit 0 (no violations) or 1
   (violations listed); any other exit (2) means nothing was checked: fix the invocation and
   re-run it **once** (`orchestrator-rules.md`); a second failure stops the scan before `s11`,
   since `s10` is never skipped. Empty output after a failure is never a pass. The skip set holds
   only records this run restored whole in an unchanged tree; a restored record that `s7` gave an
   `also_seen_at` entry is not in it. After the verdicts, `assets/apply_s10.py` appends
   `"s10-skipped-unchanged"` to `verification.verified_by` (once, if absent) on each finding `s10`
   finally skips and on no other, because the mark asserts a fact only `s10` knows, and counts
   them into `coverage.stage_counts.s10_skipped_unchanged`.
2. **Anything else** that is not contested: `--compare` lists the id (or failed), the prior run
   has no `cited_file_hashes` (it predates schema 1.1), the `sink_ref`s differ, the prior record's
   `verified_by` has neither `"s10"` nor `"s10-skipped-unchanged"`, or the id is absent from that
   document. **Nothing about the verdict is inherited**: `verification.verdict`, `cvss_vector`,
   `verified_by` and `corrections` come only from this run's `s6` and `s10`, which it goes through
   like a new finding. Only history is kept: `status` is `regressed` if the id is absent from that
   document's `findings[]`, otherwise `carried`; `first_seen_run` is the prior record's (from the
   latest prior run that confirmed the id).
3. **Contested:** the carve-out below.

A skipped finding keeps the verdict of the skill version that last verified it; a methodology
change is a reason to scan in `fresh` mode.

"Don't re-hunt known-confirmed" (`s3`, above) means don't dedicate a chunk whose sole purpose is
re-proving something already proven — it does not make that location invisible. If no chunk
covers it this run at all, `s4` produces nothing there, `s5` has nothing to stamp, and the id is
simply absent from this run's `findings[]`. That absence is exactly what feeds
`run.apparently_fixed` (filled after `s10`, rendered by `s11`, below), and exactly why that list needs
a caveat: absence is consistent with "genuinely fixed" and with "nobody looked this run," and only
`coverage` can tell them apart.

Per the precedence established above, a contested id is the carve-out: it is not carried forward
with `s6` or `s10` skipped, even though it qualifies as known-confirmed, because the entire point
of `s3`'s dedicated resolving chunk is to earn an independently verified verdict this run — if
`s5` carried the old verdict forward regardless, the resolving chunk would produce a fresh
candidate that never actually gets re-verified, and "resolve definitively" would not be true.

### `s11` — "Since last run"

Reports new / carried / regressed from each finding's `status`, and the apparently-fixed list from
`run.apparently_fixed`. That field is filled after `s10`, immediately before the final
validation, so `s10` rejections and id recomputes are reflected: every known-confirmed id (from
`s0`) that is not in this run's `findings[]`. `s11` reads it from `findings.json` and never diffs
ids itself.

**A known-confirmed id absent from this run is not a claim that the bug is fixed.** The tool
cannot make that claim — absence is equally consistent with "the run didn't look there," per the
carry-forward mechanics above, and an id can also be absent because its sink is now reported under
a different suffix. The report words it "No longer detected", never "fixed", and prints
beside the list the coverage facts that bear on it: the chunks completed out of those planned, and
the lenses skipped (exact text in `reporting.md`). An apparently-fixed list reported without that
cross-reference is not reporting a result, it's reporting a guess dressed as one.

## Chain continuity

A chain's id is derived from the ordered sequence of finding ids it comprises
(`chain_id(step_ids)`, see `findings-schema.md`'s "Deriving `id`" section) — not from anything about the chain itself. That has a direct
cross-run consequence: **a chain whose constituent findings all recur, in the same order, is
itself a recurring chain** — it hashes to the same `chains[].id` automatically, with no separate
chain-level memory to load or reconcile. Unlike findings, chains need no dedicated entry in `s0`'s
three sets above.

That recurrence still depends on the findings staying visible for `s8` (chain analysis, which
looks at "the entire surviving finding set together," unchanged in shape from before this
memory feature existed) to re-notice the link. This is exactly what carry-forward guarantees:
because a known-confirmed finding is carried into `findings[]` with `status: carried` rather than
silently dropped, it is still there for `s8` to see and re-assemble into the same chain this run,
whenever some chunk passes over it, even one `s3` did not aim at it.

Chains have no `rejected[]` counterpart and no `verification` field of their own — every entry in
`chains[].steps` must already resolve to a live id in `findings[]` (see `findings-schema.md`'s
"Deriving `id`" section), which by construction only holds already-confirmed findings. So there is
no unconfirmed-chain state to filter the way `findings[]`/`rejected[]` needed the
`verification.verdict` filter, and no chain-level "contested" concept — a chain simply is or isn't
in `chains[]` for a given run.

For `s11`'s reporting: the same recurrence check that applies to findings applies unchanged to
chains — comparing this run's `chains[].id` set against a prior run's `chains[].id` set is a
valid, complete recurrence check on its own, with no extra derivation step, because `chain_id` is
already deterministic over its ordered steps.

## Modes: `incremental`, `additive` and `fresh`

`incremental` is the default once a prior run has saved the state it needs (§Incremental mode);
until then `additive` is. `additive` (a full re-hunt that uses history as this file describes) and
`fresh` stay available on request; `fresh` is what a user gets by asking for a "fresh scan" or to
"ignore prior runs."

**`fresh` does not mean the pipeline forgets.** `run.prior_runs` is a required field regardless of
`mode` — there is no schema exception that lets a `fresh` run omit it — so run history is always
recorded, `runs.json` still gains an entry, and this run still gets `run-N/findings.json` written
to the memory directory exactly as an `additive` run would. What `fresh` actually does is
narrower: it stops history from *influencing* this run. Concretely, `s3` does not weight chunk
ranking toward coverage gaps or add contested-resolution chunks, and `s5` does not carry anything
forward — every finding in a `fresh` run's output goes through `s4` and a full `s6` pass and comes
back `status: new` with `first_seen_run` = `run.n`, regardless of what any prior run found.
Whether `s0` still bothers computing the three sets in `fresh` mode is an implementation detail;
the contract is only that `s3`, `s5` and the end of `s10` must not act differently because of them.

The mode rule above covers `s11` too: in `fresh` mode `run.apparently_fixed` is `[]`, because
fresh mode ignores history, so "Since last run" lists every finding as new and nothing as no
longer detected. The run is still recorded for the next one, as above.

`fresh` also restarts coverage: in place of staging `<memory-dir>/ledger.json` (`orchestrator-rules.md`
**Ledger.**), run `python -I skills/security-scan/assets/ledger.py reset <work-dir>/ledger`, so the
ledger `s11` saves holds only this run's reads. `<memory-dir>/ledger.json` stays until `s11` replaces
it, so a `fresh` scan that stops early keeps the old coverage.

## Incremental mode

A rescan that reviews what changed since the last run, re-checks each finding the change could
affect and carries the rest. It needs what the last run saved in `<memory-dir>`: `ledger.json`,
`survey-map.md`, `threat-model.md` and `boundary-files.json`; when one is missing (history from
an older version), or the latest `run-N/findings.json` cannot be read, run `additive` instead
(`prefilter.py` says so and switches when it finds that run unreadable). `SKILL.md` and the
rest of this file apply except where this section says otherwise. In order:

**1. s0.** As `SKILL.md` §0, passing `--prior` (the latest `run-N/findings.json`) to
`scan_prep.py`, which fills `history_reachable` for the fix-checks and `history_repin` (s5 moves a
carried history-only finding whose commit is gone to the commit of the lead that still holds its
secret), and `--mode incremental` to the
contested command. Copy `survey-map.md`, `threat-model.md` and `boundary-files.json` from
`<memory-dir>` into `<work-dir>` (copy command in §Storage layout), then compare the tree with
the ledger:

```bash
python -I skills/security-scan/assets/ledger.py diff <memory-dir> <work-dir>
```

It writes `<work-dir>/changes.json`: `changed` (content differs from the ledger, added files
included), `added`, `deleted`, `renamed` (`[old, new]` pairs, by git rename detection or identical
content), `boundary_changed`, `lenses_changed` (lens files whose text changed), `uncovered`
(attack-surface files never deep-dived at their current hash) and `coverage` (`deep_dived` and
`attack_surface` before this run). Print its counts rather than counting by eye:

```bash
python -I -c "import json,sys;c=json.load(open(sys.argv[1],encoding='utf-8'));print(', '.join('%s %d'%(k,len(c[k])) for k in ('changed','added','deleted','renamed','lenses_changed','uncovered')),'| boundary_changed',c['boundary_changed'])" "<work-dir>/changes.json"
```

**Nothing changed** means `changed`, `deleted`, `renamed` and `lenses_changed` are all empty (a
changed boundary file is a changed file). Step 2 is then skipped and step 3 plans only the
coverage slice. With `uncovered` empty as well, no s4 agent is dispatched, `s7.json` is `[]`,
`s8.json` is the prior run's chains less any step no longer in this run's `findings[]` (a chain
left with no step is dropped), written after the s6-stage assembler run with:

```bash
python -I -c "import json,sys;L=lambda p:json.load(open(p,encoding='utf-8'));ids={f['id'] for f in L(sys.argv[2])['findings']};ch=[dict(c,steps=[s for s in c['steps'] if s in ids]) for c in L(sys.argv[1]).get('chains',[])];json.dump([c for c in ch if c['steps']],open(sys.argv[3],'w',encoding='utf-8'),indent=2)" "<prior findings.json>" "<output-dir>/findings.json" "<work-dir>/s8.json"
```

and the chat report at s11 opens with `No changes since run <N>.`, `<N>` being the prior run's
number. Steps 4 to 7 still run, so the run record carries every finding forward, each contested id
still gets its s6, and coverage is recorded.

**2. s1 and s2: update, not rebuild.**
- Classify each path in `added` and `changed`, and the new path of each `renamed` pair, by the
  boundary-file rule (`orchestrator-rules.md` §s1); add those that qualify to
  `<work-dir>/boundary-files.json`, and remove `deleted` paths and the old path of each renamed
  pair. Then run `ledger.py diff` again: it reads the updated list, so a new middleware file sets
  `boundary_changed` at once, as does deleting a file that was on the prior list. Every later step
  reads this second `changes.json`.
- Update `survey-map.md` for the changed, added, deleted and renamed files, within s1's limits (3 KB
  or less, no source text or credential value).
- Update `threat-model.md` within its rules (§Storage layout): every T-id keeps its number, a new
  threat takes the next free one, and a threat whose boundary is gone is marked retired, never
  renumbered.

**3. s3: the work plan.** Only this, each chunk and lens citing the T-ids it tests:
- **Changed-file chunks:** the attack-surface files (code, config, template, CI/IaC, script) in
  `changed`, grouped by module; hypothesis: what the change introduced or exposed. Each chunk
  traces the callers of what changed, through re-exports and barrel files, rather than trusting an
  import list.
- **Lenses over the changed area** (the changed files and their modules in `survey-map.md`):
  `obvious-things` over the changed files, test files included, and `history_leads`; every other
  lens whose gate in `SKILL.md` §3 matches the changed files (an always-active lens always does).
- **Whole-area reruns:** each lens in `lenses_changed`; and when `boundary_changed` is true, the
  lenses that govern the changed boundary files: `access-control` and `web-protocol-auth` for auth,
  session, middleware, routing, CORS/CSRF, DI or framework security config, `ai-llm` for LLM tool
  registries and prompt builders, `iac` for CI, Docker and infrastructure files, each only when its
  gate holds.
- **Coverage slice:** `uncovered`, ranked as s3 ranks chunks (an unauthenticated entry point whose
  data reaches a sink highest), chunked from the top until the slice holds about a quarter of
  `coverage.attack_surface` files (rounded up); never less than one chunk.
- No contested chunk (step 5 gives each contested id one s6) and no `wildcard`. Each lens not run
  goes in `lenses_skipped` with reason `incremental: no change in its area` (`wildcard`:
  `incremental: runs only in additive and fresh`).

**4. Fix-checks, alongside s4.** After the last `ledger.py diff`, bundle them:

```bash
python -I skills/security-scan/assets/prefilter.py <work-dir> --fixcheck --history <memory-dir> --target <target> --mode incremental
```

It writes `<work-dir>/fixcheck/group-<k>.json` for every open confirmed finding of the last run
whose cited files changed, were renamed or were deleted (every one when `boundary_changed` is
true), and prints a `group-<k>: <ids>` line per bundle. Dispatch one `security-scan:fix-check`
agent per bundle in the same message as the s4 wave, `description` `fix-check: group-<k>`; the
prompt gives the target root and the absolute paths of the bundle, `scan-prep.json` and
`survey-map.md`, and `agents/fix-check.md` is its brief, verbatim. A `fixed` verdict puts an
`{id, title, reason}` entry in `run.fixed`, unless s4 re-finds it and s6 confirms it: then it stays open, the verdict recorded as
overridden. `still-present` and `inconclusive` refresh the record for s10 (an `inconclusive` one
whose cited files are unchanged is carried as it was). `gap` sends the new path to s6, then s10;
if s6 rejects it, the id is fixed. Failures: `orchestrator-rules.md` **Fix-check.**

**5. s5.** `prefilter.py` with `--mode incremental` (`SKILL.md` §5, `--fixcheck-failed` per
`orchestrator-rules.md`). Besides the additive rules:
- It puts each unsettled contested id's latest confirmed record into an s6 group, unless s4
  re-found it, a fix-check covers it, or a file it cites is no longer in scope (a history-only
  secret excepted).
- It restores whole, `status: carried`, with no s4 re-find needed, every other open confirmed
  finding of the last run that is in no fix-check bundle, plus each `--fixcheck-failed` one. An s4
  re-find of a carried id is dropped as its duplicate (`refound`), so the carried record keeps its
  prior `source_ref` and `preconditions`.
- `s10-skip.json` lists only the carried findings that are provably unchanged: `--compare` shows
  their cited files unchanged, `boundary_changed` is false, they are not `--fixcheck-failed`, and
  their `verified_by` holds `"s10"` or `"s10-skipped-unchanged"`. In this mode that replaces the
  whole-tree commit and dirty test (§`s5`); s10 checks every other carried finding, and the snippet
  pre-check still applies.
- It keeps the last run's positive controls whose `file_refs` files did not change, go or move
  (`s5.json` `positive_controls`); the assembler merges them with this run's.

Then update the ledger, as in every mode (`orchestrator-rules.md` **Ledger.**).

**6. s6 to s8.** As `SKILL.md`. s7 and s8 judge `findings[]` of the `findings.json` the s6-stage
assembler wrote: carried, fix-checked, re-verified and new findings together, so chains across
changed and unchanged code are kept and found.

**7. s9 to s11.** `run.json` has `mode: "incremental"`. The assembler fills `run.fixed` from the
fix-checks and the coverage totals from `ledger-totals.json`; `apply_s10.py` keeps fixed ids out
of `run.apparently_fixed`. s11 renders and persists as in every mode (§Storage layout).

## ID stability

Full derivations for both id families live in `findings-schema.md`'s "Deriving `id`" section;
this section covers only what cross-run memory specifically depends on.

**Line numbers are deliberately excluded** from the finding id (see `findings-schema.md`'s
"Deriving `id`" section) so an id survives the file around it being edited — a finding at line 40
today and line 55 next month, same file, same defect, same sink symbol, is still the same id. This is the entire mechanism that makes
"known-confirmed," "carried," and "contested" possible: without it, every edit to a file would
mint a new id and history would never match anything.

**`rejected[]` uses the identical derivation as `findings[]`.** A finding rejected in one run and
confirmed in another resolves to the same id — this is what makes the contested set computable at
all; without a shared derivation there would be nothing to compare across `findings[]` and
`rejected[]` in the first place.

**A repeated id within one run is a collision; a repeated id across runs is the signal this whole
document exists to enable — the two are not the same thing.** Within a single run's
`findings[]` + `rejected[]` combined, ids must be unique; distinct findings that derive the same id
(two sinks in one function with one CWE) get the `-2`/`-3` suffixes `findings-schema.md`'s
"Deriving `id`" section assigns, and the collision is noted in `coverage.truncation_notes`. A
suffix can shift between runs, which is why `s5` inherits a verdict only for an identical
`sink_ref` (§`s5`). Across runs, the *same* id
reappearing is expected and is exactly how a finding is recognized as `carried`/`regressed` or how
a chain is recognized as recurring — never "fix" a repeated cross-run id by suffixing it, that
would break the very matching this document describes.

**Never compute either hash by hand.** A language model attempting SHA-256 mentally produces a
wrong-but-plausible-looking id, which is worse than an obviously missing one — it silently breaks
every cross-run comparison in this document instead of failing loudly. Always run
`skills/security-scan/assets/finding_id.py`:

```bash
python -I skills/security-scan/assets/finding_id.py <path> <cwe|-> <sink_symbol>
```

```bash
python -I skills/security-scan/assets/finding_id.py --chain <step_id> [<step_id> ...]
```

Pass `-` for `<cwe|->` when the finding has no CWE. If `<path>` could itself be misread as a flag
— most importantly a path that is literally `--chain` — force the three-argument finding form with
the POSIX end-of-options marker instead of the bare form:

```bash
python -I skills/security-scan/assets/finding_id.py -- <path> <cwe|-> <sink_symbol>
```

The chain form's inputs are ordered, and order is significant: `chain_id` hashes the sequence of
step ids with a `chain:` domain separator applied before hashing, so reordering `steps` produces a
different id (correct — a chain's steps are an attack sequence, not a set) and a chain id can
never collide with a finding/rejected id even for inputs that would otherwise encode identically.
See `findings-schema.md`'s "Deriving `id`" section for the full derivation of both families.
