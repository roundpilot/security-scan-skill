# Orchestrator rules — s0 checks, dispatching s4, s6 and s10, and applying their results

*Modified from [visa/visa-vulnerability-agentic-harness](https://github.com/visa/visa-vulnerability-agentic-harness) (Apache License 2.0, Copyright 2026 Visa, Inc.). See NOTICE for details.*

Every `skills/security-scan/...`-rooted path below (e.g. `skills/security-scan/assets/finding_id.py`) resolves from this skill's base directory (the plugin's `skills/security-scan` folder), not from this literal repo layout. `<target>`, `<memory-dir>`, `<work-dir>` and `<output-dir>` are as `SKILL.md` §0 defines them; hand them to scripts and agents as absolute paths, `~` expanded.

## s0

**Start-outside check.** This prints every `CLAUDE.md`, `CLAUDE.local.md`, `AGENTS.md`, `.mcp.json`
and `.claude` anywhere in the target, names matched case-insensitively, when the session's working
directory (`<session-dir>`) and the target overlap, either inside the other; it prints nothing
otherwise:

```bash
python -I -c "import os,sys;c,t=(os.path.normcase(os.path.realpath(p))+os.sep for p in sys.argv[1:3]);n={'claude.md','claude.local.md','agents.md','.mcp.json','.claude'};print(*[os.path.join(d,x) for d,s,f in os.walk(t) for x in s+f if x.lower() in n] if c.startswith(t) or t.startswith(c) else [],sep=chr(10))" "<session-dir>" "<target>"
```

Any line printed: stop, and tell the user to start a new Claude Code session from a folder outside
the target and give it the target's path, because the target's own instructions and settings load
into a session started inside it.

**Work directory.** A `<work-dir>` left by an aborted scan holds that scan's agent results, which
s5 would read as this run's: delete it before `scan_prep.py`. `scan_prep.py` exit 2 is a usage
error or an unreadable `--prior`: fix it and re-run (a last run whose `findings.json` cannot be
read: run `additive`, without `--prior`). Exit 3 wrote nothing: the scan continues only
after the user removes the listed keys from the target's git config or points it at a fresh
clone, and `scan_prep.py` then exits 0. Never write `scan-prep.json` yourself. Beside it,
`scan_prep.py` writes `scope.json`, the compact copy whose path the s4, s6 and fix-check prompts give.

**Active-run marker.** After `scan_prep.py` exits 0, write the marker
`~/.claude/security-scan/active-run.json`. While it exists, the plugin's capture hook
(`hooks/capture.py`) copies the reply of every `security-scan:` agent in this session into
`<work-dir>/agents/`; a null `session_id` means any session.

```bash
python -I -c "import json,os,sys;p=os.path.expanduser('~/.claude/security-scan/active-run.json');os.makedirs(os.path.dirname(p),exist_ok=True);json.dump({'work_dir':sys.argv[1],'session_id':os.environ.get('CLAUDE_CODE_SESSION_ID')},open(p,'w',encoding='utf-8'))" "<work-dir>"
```

Delete it at the end of s11 and whenever the scan stops earlier, for any reason:

```bash
python -I -c "import os;p=os.path.expanduser('~/.claude/security-scan/active-run.json');os.path.exists(p) and os.remove(p)"
```

`run.json` needs these `scan-prep.json` fields; print them rather than counting `files` by eye:

```bash
python -I -c "import json,sys;d=json.load(open(sys.argv[1],encoding='utf-8'));print(json.dumps(dict(target_path=d['target_path'],repo_slug=d['repo_slug'],commit=d['commit'],dirty=d['dirty'],file_count=len(d['files']),history_leads_truncated=d['history_leads_truncated'],skipped_links=d['skipped_links'],unreadable=d['unreadable'])))" "<work-dir>/scan-prep.json"
```

The last three are for `coverage.json`: when `history_leads_truncated` is true or `skipped_links` or `unreadable` lists a path, add a `truncation_notes` entry naming it.

## s1: `boundary-files.json`

A JSON list of the repo-relative paths of every security-boundary file: one whose change can alter
the protection of other files — middleware, proxies, route registration and routing config, auth
and session code, CORS/CSRF config, DI wiring, framework security config (`next.config.*` and the
like), LLM tool registries and prompt builders, and CI/Docker/IaC files. An individual route
handler is not one, nor is a module whose routes are declared by decorators on its own handlers (a
Flask blueprint, a FastAPI router with its handlers); the file that mounts or registers such
modules (the app factory, blueprint registration, `urls.py`) is.

## Dispatching s4, s6 and s10

Dispatch each wave's agents by type — `security-scan:s4`, `security-scan:s6`,
`security-scan:s10`, and in an incremental s4 wave `security-scan:fix-check` — all in parallel, in
a single message. Each agent's brief, `agents/s4.md`, `agents/s6.md`, `agents/s10.md` or
`agents/fix-check.md` at the plugin root, is its system prompt, applied verbatim,
never paraphrased: the briefs are the accumulated false-positive-suppression logic of the whole
methodology, and paraphrasing them tends to quietly drop the precision they exist to add. Never
run s4, s6, s10 or a fix-check yourself, whatever the repo's size.

The prompt holds the absolute target root (repo-relative paths in the records resolve against it),
the absolute paths of the inputs the stage's section in `SKILL.md` lists, and the task — never
source text, records or a brief. An s4 agent's `description` starts `chunk: <name>` or
`lens: <lens-name>`. An agent that cannot read an input replies `INPUT NOT READ: <path>` and
nothing else (any other failed Read is evidence for its task, not a reason to stop).

**Capture.** The hook writes each reply, credentials masked, to `<work-dir>/agents/<agent-id>.json`
(`status` `ok`, `input-not-read` or `unparsed`); the scripts read replies only from there, and
every dispatch gets a fresh agent id, hence a fresh file. After each wave, `<work-dir>/agents/`
must have gained one file per agent dispatched. Fewer, or a line added to
`<work-dir>/hook-errors.log` since the wave started (note its line count before each wave), means
capture is not working (the plugin is not installed or enabled, or the marker is wrong): stop,
delete the marker and tell the user.

**Failure and re-dispatch.** An agent failed when its capture's `status` is not `ok` (read
`<work-dir>/agents/*.json` after each wave), or when a script lists it: `prefilter.py`'s
`failed agents: <ids>` (s4 agent ids) or `failed fix-check agents: <ids>`, or the assembler's or
`apply_s10.py`'s `re-dispatch: <ids>` (s6 and s10 finding ids). Fix a wrong input path and
re-dispatch once with the same `description` (s6 and s10 ids as their paragraphs below say). Once
the re-dispatch has replied, delete the failed capture `<work-dir>/agents/<agent-id>.json` (if
there is no such file, leave it) — a capture whose `status` is not `ok`, or an s4 or fix-check
capture `prefilter.py` listed; never an
`ok` s6 or s10 capture, whose other ids' verdicts still count. Then re-run the stage's script
(`prefilter.py` for s4 and fix-check agents).
Each agent or id is re-dispatched at most once; after a second failure the stage's outcome below
applies.

**s4.** A second failure is a coverage gap: the chunk is left out of `chunks_completed`, or the
sweep's lens moves from `lenses_run` to `lenses_skipped` with the reason; its capture stays, and
s9 adds a `truncation_notes` entry for it.

**Fix-check.** `prefilter.py` prints `fix-check unanswered: <ids>` for bundled findings no valid
reply covers. Re-dispatch the bundles that hold them once, with the same `description`, and re-run
`prefilter.py`. For ids it lists again, re-run it with `--fixcheck-failed <id>[,<id>...]` naming
them, and pass that same flag on every later `prefilter.py` run. Each such finding is carried as it
was, never fixed and never skipped at s10, and s9 adds one `truncation_notes` entry naming them.
The assembler exits 2 while any id is unanswered and not so named.

**s5.** `prefilter.py` prints `history: N runs`: fewer than `runs.json` lists means a wrong
`--history` (fix it and re-run) or an `unreadable history:` run (note it in `truncation_notes`).
`compare: every prior finding changed; check --target`: make `--target` the absolute repository
root and re-run once (`cross-run.md` §`s5`). `failed agents: <ids>` names the s4 agents with no
result; once their re-dispatches are in, it lists only second failures. `group-<k>: <ids>` lines
are the s6 bundles. `s5.json` holds `survivors` (the s6 candidates, bundled as `groups`),
`rejected`, `restored` (prior records restored whole, carried ones included), `fixchecked`
(fix-check records bound for s10), `fixed` (`{id, title, reason}` per id a fix-check found fixed), `overridden` (ids whose
`fixed` verdict an s4 re-find takes to s6), `dropped` (s4 re-finds of a fix-checked id),
`refound` (s4 re-finds of a carried id), `moved` (new id to old id), `failed_agents`,
`failed_fixcheck` (fix-check agent ids), `fixcheck_failed` and `fixcheck_unanswered` (finding
ids), `positive_controls` (prior controls an incremental run keeps) and `notes` (its collision
suffixes, which s9 adds to `truncation_notes`); `s10-skip.json` lists the ids s10 may skip.
`incremental: the last run is unreadable, running additive` (on stderr): the run is `additive` from here (pass
`--mode additive` from then on).

**Ledger.** In every mode, once `prefilter.py` lists no s4 agent awaiting re-dispatch, stage the
ledger and record this run's deep-dive reads (copy command: `cross-run.md` §Storage layout); in
`fresh` mode run `ledger.py reset <work-dir>/ledger` in place of the copy:

```bash
python -I -c "import os,shutil,sys;os.makedirs(sys.argv[2],exist_ok=True);[shutil.copy(os.path.join(sys.argv[1],n),sys.argv[2]) for n in sys.argv[3:] if os.path.exists(os.path.join(sys.argv[1],n))]" "<memory-dir>" "<work-dir>/ledger" ledger.json
python -I skills/security-scan/assets/ledger.py update <work-dir>/ledger <work-dir> --run <n>
```

`update` writes `<work-dir>/ledger/ledger.json`, which s11 saves, and `<work-dir>/ledger-totals.json`,
which every later assembler run reads for `coverage.deep_dived_total`, `attack_surface_total` and `files_examined`.
It never writes `<memory-dir>`, so a scan that stops before s11 credits no coverage. Exit 2 names
bad input: fix it and re-run.

**s6.** At the end of s6, write `run.json` and `coverage.json` (below), `[]` into `s7.json` and
`s8.json`, and run the assembler command in `SKILL.md` §9. Exit 3 prints `re-dispatch: <ids>`:
ids whose s6 block is missing, repeated, shared, conflicting or unparsable. When it lists every
id of a group, re-dispatch that group's bundle; otherwise re-dispatch each listed id alone, from a
one-record bundle cut from its `s6/group-<k>.json`:

```bash
python -I -c "import json,sys;d=json.load(open(sys.argv[1],encoding='utf-8'));d=d['findings'] if isinstance(d,dict) else d;json.dump([r for r in d if r['id']==sys.argv[3]],open(sys.argv[2],'w',encoding='utf-8'),indent=2)" "<source>" "<work-dir>/s6/one-<id>.json" "<id>"
```

Then re-run the assembler. For ids it lists again, re-run it with `--s6-failed <id>[,<id>...]`
naming them, and pass that same flag on every later assembler run (s9 included): each becomes a
`LOW_CONFIDENCE` rejection at s6 with `reason` `s6 could not verify (dispatch failed twice)`,
and one `truncation_notes` entry names them; the scan goes on. On exit 0, `findings[]` of the
`findings.json` it wrote is the confirmed set s7 and s8 judge, restored records included; s9 runs
the assembler again with their `s7.json` and `s8.json`.

**s8.json** is either a list of chains, or `{"chains": [...], "drop_positive_controls":
[<title>, ...]}` when s8 finds that s4 positive controls no longer hold: the assembler drops the
controls with those titles (exit 2 if a title matches none). Each chain has the `chains[]` fields
of `findings-schema.md` except `id`, which the assembler derives from `steps`.

**s9 inputs.** `run.json` is the `run` object of `findings-schema.md` without `fixed` and
`apparently_fixed`, which the assembler adds: `id` (`<repo-slug>-run-<n>`), `n`, `target_path`,
`repo_slug`, `commit`, `dirty` and `file_count` (from the command in s0 above), `date` (ISO 8601
beginning `YYYY-MM-DD`), `tech_stack` (s1), `mode`, and `prior_runs`, one `{n, date,
findings_count}` per `runs.json` entry (`findings_count` is its `findings`). `coverage.json`
holds `chunks_planned`, `chunks_completed`, `lenses_run`, `lenses_skipped` (`{lens, reason}`
each) and `truncation_notes`; the assembler computes the rest. Exit 2 names bad input, such as an
`s7.json` id that is not in `findings[]`: fix the file and re-run. Exit 1: see **Fixing a
violation** below.

**s10.** The bundler (`check_snippets_match_source.py --write-bundles`) exiting 2 checked
nothing: fix the invocation and re-run it once. When every finding has a `file:` violation saying
its file does not exist under the target root, the `<target>` argument is wrong; fixing it counts
as that re-run. A second failure stops the scan before s11: delete the marker and tell the user.
Never dispatch s10 without a bundle, and never skip the stage; with no `group-` line, still run
`apply_s10.py`, which stamps and counts the skipped findings. `apply_s10.py` prints a tally,
`id <old> -> <new>` and chain changes, the validator's violations, and:

- `re-dispatch: <ids>` — nothing was applied for these ids (`Applying the verdict` below). Re-run
  the bundler (it re-bundles every finding), dispatch once more each bundle that holds a listed
  id, and re-run `apply_s10.py`; it applies each id's block once and ignores the rest. An id
  listed again stops the scan before s11 and is reported to the user: s10 never runs inline and
  the s10 stage as a whole is never skipped. Nothing is rendered from a document with unchecked
  findings.
- `fresh s6: <ids>` — restores voided by an s10 correction. For each id, cut a one-record bundle
  from `<output-dir>/findings.json` with the command above, dispatch one `security-scan:s6`
  agent on it, and apply its verdict to `findings.json` yourself, as s9 would. This is the single
  sanctioned edit of `findings.json`. `TRUE_POSITIVE` at 7/10 or more appends `"s6"` to
  `verification.verified_by` and takes the reply's `cvss_vector`. Anything else moves the finding
  to `rejected[]` with its `id`, `title`, `file` and `line_start`, `rejected_at_stage: "s6"`,
  `duplicate_of: null` and the reply's `cvss_vector`: a `FALSE_POSITIVE` with `reason_code`
  `FALSE_POSITIVE`, `reason` the verdict line's reason text, and its `sink_ref` and
  `cited_file_hashes`; a `TRUE_POSITIVE` under 7/10 with `reason_code` `LOW_CONFIDENCE` and
  `reason` `s6 confidence <N>/10: <reason text>`; a second failed dispatch with `reason_code`
  `LOW_CONFIDENCE`, `reason` `s6 could not verify (dispatch failed twice)`, `cvss_vector: null`
  and a `coverage.truncation_notes` entry `s6: could not verify <id> (dispatch failed twice)`.
  A rejected finding also leaves every chain's `steps` (drop a chain left empty; re-derive the
  others' `id` with
  `python -I skills/security-scan/assets/finding_id.py --chain <step_id> [<step_id> ...]`).
  Leave `coverage.stage_counts` as it is: after such a rejection its `verified` and `deduped`
  still count that finding. Then re-run `apply_s10.py` to re-fill `run.apparently_fixed` and
  validate; it repeats the `fresh s6:` line, which needs no second pass.
- Exit 2 names the problem (a document that fails validation, or `--history` loading no prior run
  while `run.prior_runs` lists some): fix it and re-run. Exit 1: see **Fixing a violation**.

**Fixing a violation.** The assembler, `apply_s10.py` and the validator
(`python -I skills/security-scan/assets/validate_findings.py <output-dir>/findings.json`) print
`<json-pointer>: <message>` lines; the renderer prints `missing field for {{SLOT}}: <dotted.path>`.
Fix the input the violation leads back to — `run.json`, `coverage.json`, `s7.json` or `s8.json`,
or, for a finding or rejection record, that record in `<work-dir>/s5.json` — never a capture in
`agents/` and never `findings.json`, then re-run the assembler. Once s10 has started, re-assembling
drops s10's applied verdicts: run `apply_s10.py` straight after (with its ledger gone it re-applies
every captured s10 reply), redo any `fresh s6:` edit, and handle a `re-dispatch:` line as above.

**Applying the verdict:**

`skills/security-scan/assets/apply_s10.py` applies these rules to the captured s10 replies; never
apply an s10 verdict by hand.

For a group, every id sent needs exactly one block of its own; re-dispatch any id whose block is
missing, repeated or shared, and apply nothing for it until its own block arrives.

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

Either outcome can break a chain: `REJECTED` removes an id `chains[].steps` may cite (the chain
loses that step; one left with none is dropped), and a recomputed `id` replaces its `steps` entry.
Either way the chain's own `id` is re-derived with `finding_id.py --chain` over the updated
`steps` — a stale hash is well-formed and the validator won't catch it. A `CORRECTED:` that
changes `file`, `source_ref`, `sink_ref` or `also_seen_at` re-hashes that finding's
`cited_file_hashes` with `skills/security-scan/assets/file_hash.py` so they stay complete.

`apply_s10.py` re-runs the schema validator on the document it writes; only its exit 0, with no
`re-dispatch:` line, makes `findings.json` final.
