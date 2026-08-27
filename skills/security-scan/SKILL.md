---
name: security-scan
description: >
  Runs an 11-stage agentic SAST review (survey, threat-model, decompose, deep-dive, prefilter,
  adversarial-verify, dedup, chain, emit-json, fact-verify, render) entirely through Claude
  Code's own Read/Glob/Grep/Bash/Agent tools — no separate scanner install, no separate API key.
  Produces a schema-validated findings.json plus a Markdown report, an interactive HTML
  dashboard, CWE/CVSS-rated findings, exploit chains, and a rejected-findings audit trail. Use
  this whenever the user asks to security-scan, audit, pentest, or vulnerability-scan
  a codebase/repo, wants a SAST-style review, asks to find vulnerabilities or security issues in
  a project. This is a real, thorough, multi-pass
  review meant to replace running a dedicated scanner tool — don't substitute a quick
  grep-for-eval() skim when this skill applies. ALWAYS confirm the target repo path and get
  explicit authorization to scan it before starting.
---

# Security Scan (agentic SAST)

*Modified from [visa/visa-vulnerability-agentic-harness](https://github.com/visa/visa-vulnerability-agentic-harness) (Apache License 2.0, Copyright 2026 Visa, Inc.). See NOTICE for details.*

You are about to act as an 11-stage static-application-security-testing pipeline, running the
whole thing with your own tools instead of a separate scanner binary: survey → threat-model →
decompose → deep-dive → prefilter → adversarial-verify → dedup → chain → emit/validate JSON →
fact-verify → render. Each stage hardens the last; skipping one — especially s6 or s10 — is the
single biggest cause of a false-positive-riddled report.

Findings are **triage candidates for human review, not confirmed vulnerabilities** — say so in the
report. Runs are non-deterministic; `references/cross-run.md` reconciles a second pass's
differences across runs.

## 0. Before you start

Confirm two things with the user if either is unclear from context:

1. **Target repo path.** Don't guess at a path from an ambiguous reference.
2. **Authorization to scan it.** Never run this against a repo without the user's confirmation
   they're authorized to assess it. Skip re-asking only when they've already made it obvious
   (e.g. "scan my repo at ~/foo"); don't skip it when scope is unclear (a third-party path, a
   URL, a repo merely mentioned in passing).

A `skills/security-scan/...`-rooted command runs from the skill's install location; others run
against the confirmed target.

Also check the repo's rough size (`git ls-files | wc -l`) — 20 files vs. 20,000 need different
chunking, see s3.

Then resolve run context per `references/cross-run.md`: derive `repo-slug`, look for
`~/.claude/security-scan/<repo-slug>/runs.json`, and set `mode` — `additive` (default) unless the
user asked for a fresh scan ignoring history. Load prior `run-N/findings.json` files and derive
the known-confirmed / coverage-gap / contested id sets s3 and s5 use. No `runs.json` yet: this is
run `n = 1`, all three sets empty. `<output-dir>` below is `<target-repo>/security-scan/` — see
`references/cross-run.md` for how s9–s11 use it across runs.

## 1. Survey (s1)

Explore with Glob/Grep/Read — don't read every file cover to cover, this stage builds a map:

- **Primary language(s)** and module breakdown (name, files, one-line purpose each).
- **Entry points** — where untrusted input enters: HTTP/RPC handlers, IPC, file parsers, CLI arg
  parsers, deserializers, MQ consumers. Tag each `network | ipc | file | cli | deserialization |
  other`, and whether it's reachable without authentication.
- **Unsafe sinks** — dangerous ops entry-point data might reach: `exec`/`eval`/`system`,
  `pickle.loads`/`yaml.load`, `strcpy`/`sprintf`/memcpy, raw SQL concatenation, filesystem path
  joins. Adapt the list to the language(s) you find.
- **A rough call graph** from entry points toward sinks — good enough to reason about
  reachability, not compiled. This is a *textual* read: dynamic dispatch, reflection, and
  framework routing can hide real paths from you.

Exclude `.git`, `node_modules`, `vendor`, `dist`, `build`, `.venv`, and test/fixture/mock
directories as attack surface — but glance at them for committed secrets (see s4/s5).

Keep this stage's output in your own working notes — you'll reference it constantly later.

## 2. Threat model (s2)

From the survey — not raw code — reason about what this system *is*: system context (1–3
sentences), assets (tag sensitivity `low|medium|high|critical`), trust boundaries (where
untrusted input enters or privilege changes), and the threats at each boundary. The STRIDE
walkthrough and the per-threat field list now live in `references/baselines.md` — read them
there rather than reconstructing from memory. Every boundary needs at least one threat; if none
genuinely apply, say why rather than staying silent.

Classify the repo's kind(s) — can be more than one, each defined with its gate in
`references/baselines.md` — and apply the matching baseline checklist there as a floor: keep an
item only if a matching surface exists here.

## 3. Decompose (s3)

Turn the survey + threat model into a **risk-ranked hunting plan**: chunks of files to deep-dive
together, each citing the threat (T-id) it tests and a specific hypothesis, not "look for bugs
here" — name the entry point, the suspected sink, and why. Rank chunks where an unauth-reachable
entry point's data flow reaches a sink in the same chunk highest. If run history exists
(`references/cross-run.md`), weight toward coverage gaps and add one chunk per contested id;
don't re-prove known-confirmed ids that aren't contested; skip this in `fresh` mode. Keep chunks
small enough to read every line, not skim.

**Specialist sweeps** — repo-wide passes for cross-cutting bug classes a per-file read misses.
Each lens's checklist (plus a HARD GATE, for every lens but `crypto`) lives in its own file under
`references/lenses/`; pass it verbatim to the sweep agent (s4). Gate on matching surface; record
every gate decision, run or skip, in `coverage`.

| Lens | Gate | Focus |
|---|---|---|
| `logic-bug` | always active | TOCTOU races, state-machine flaws, overflow |
| `access-control` | always active | IDOR/BOLA, missing authz, tenant leakage |
| `feature-abuse` | always active | Feature abused across a trust boundary |
| `obvious-things` | always active | Hardcoded keys, debug flags, open admin routes |
| `wildcard` | >50 files in scope | Whatever the other 12 lenses don't cover |
| `crypto` | crypto/key API used | Weak crypto, JWT alg-confusion, IV reuse |
| `deserialization` | deserializer API used | Unsafe deserialization toward RCE |
| `batch-etl` | file/CLI entry or COBOL/JCL | Path traversal, landing-dir TOCTOU, CSV injection |
| `iac` | IaC/CI config present | Wildcard IAM, public exposure, root containers |
| `ai-llm` | builds prompts / LLM SDK / MCP | Prompt injection, unsafe tool dispatch |
| `client-side` | SPA/extension/webview code | XSS, postMessage/CORS confusion, state exfil |
| `web-protocol-auth` | own HTTP/session/token logic | Divergent parsing, defective verification |
| `memory-safety` | native/unsafe memory code | OOB read/write, UAF, overflow |

## 4. Deep-dive (s4)

This is where you read code and produce findings. For each chunk, read every file in scope fully
— don't stop at the first hit — and apply the quality bar, exclusion rules, self-verification
gate, exhaustiveness, and severity guidance from `references/stage-prompts.md` **verbatim**: it's
the accumulated false-positive-suppression logic of this methodology; paraphrasing drops
precision. In short: trace data flow concretely (no traced flow = no finding), check for upstream
protections before reporting, require a concrete exploit for every finding, and don't stop at one
finding per chunk.

**For Java chunks**, also fold in the matching framework block(s) from
`references/framework-hints-java.md` — a chunk can match several of its blocks.

**Positive controls**: only-bad-news is a less trustworthy report, so record controls held —
parameterized queries, CSRF protection, output encoding, an authz gate that blocks — into
`positive_controls[]` as `{title, description, file_refs[]}`.

**How to execute**: beyond a handful of chunks, delegate to `Agent` — one agent per chunk or
sweep, in parallel, in a single message. Give each agent the chunk's files/hypothesis, the s4
brief from `references/stage-prompts.md`, s0's prior-run context (skip known-confirmed, settle
contested), and — for a sweep — the matching lens file verbatim from `references/lenses/`. For a
small repo, inline is fine; use judgment on scale.

## 5. Pre-filter (s5)

Mechanical, no extra reasoning — apply while compiling s4's finding list. Nothing is discarded:
each exclusion moves to `rejected[]` with the stated `reason_code`, `rejected_at_stage: "s5"`.

- Test/mock/example/fixture path **unless** it reports a hardcoded credential or secret →
  `reason_code: TEST_PATH`.
- Citing a file that doesn't exist in the repo (hallucinated path) → `HALLUCINATED_REF`.
- Confidence below 0.5, or missing both `source_ref` and `sink_ref` → `LOW_CONFIDENCE`.
- Same-file + same-vuln-class within ~10 lines: keep one, move the rest to `rejected[]` as
  `DUPLICATE_OF`, `duplicate_of` naming the survivor.
- **Carry forward**: if a candidate matches a known-confirmed id from `references/cross-run.md`
  and isn't also contested, stamp `status: carried`, restore `first_seen_run`, `cvss_vector`, and
  `verification.verdict` from that prior run (leave `verified_by`/`corrections` to accumulate
  fresh this run) and skip a fresh s6 pass. A contested id always gets a full s6 pass regardless of
  history.

## 6. Adversarial verify (s6)

For every survivor, run a **second, independent, skeptical pass** trying to prove it wrong — the
stage that separates a credible report from a noisy one. Re-open the cited file yourself (the s4
description is a claim, not evidence), walk the call chain to an external entry point or a dead
end, and hunt for a defeating control (validation, framework encoding, an authz gate, a feature
flag, dead/test-only code). `TRUE_POSITIVE` only when an external/lower-privileged entry point is
reached AND no control fully closes the path AND impact is real; otherwise `FALSE_POSITIVE`,
moved to `rejected[]` (`FALSE_POSITIVE`, `rejected_at_stage: "s6"`, `cvss_vector` scored
regardless of verdict). Full brief, decision rule, CVSS grammar: `references/stage-prompts.md`.

**Every `TRUE_POSITIVE` here gets `"s6"` appended to `verification.verified_by`** — mirroring
s10 — so the array always records that this stage looked.

**How to execute**: delegate to `Agent`, one agent per finding, in parallel, briefed with the
mandate above — a fresh agent is far better at trying to kill a finding than you, still in the
context that found it. For a handful of findings, inline is fine.

## 7. Dedup (s7)

Collapse findings describing the **same underlying defect** — "would one fix close both?" Keep
genuinely separate fixes separate; attach collapsed instances as "also seen at" rather than
dropping them. Full rules: `references/reporting.md`.

## 8. Chain analysis (s8)

Look at the **entire surviving finding set together** — do this inline, not delegated.

- Reassess severity: pre-auth or post-auth? Sandboxed? What primitive (read, write,
  control-flow, leak, DoS)? Anchor to CVSS band: Critical 9.0–10.0, High 7.0–8.9, Medium
  4.0–6.9, Low 0.1–3.9.
- Hunt for chains worse than any single bug: an info leak plus memory corruption; an auth-bypass
  logic flaw plus a post-auth bug; a finding plus a known unpatched CVE.
- A genuine compensating control downranks a chain rather than reporting theoretical max
  severity.
- For each chain: title, ordered steps, severity, blocking controls, narrative — id derivation
  happens in s9.
- Confirm s4's `positive_controls[]` still hold.

## 9. Emit + validate JSON (s9)

Assemble `findings.json` per `references/findings-schema.md`: `findings[]` from the s5–s8
survivors, `rejected[]` from what s5–s6 set aside (s10 adds more next). Derive every
`id` — findings, rejected, chains (`--chain`, over s8's ordered `steps`) — with
`assets/finding_id.py`, never by hand. Also record `coverage.stage_counts`
(`raw`/`filtered`/`verified`/`deduped`) from the s4/s5/s6/s7 finding counts so s11 has real
numbers to render, not invented ones. Then validate and fix every violation before continuing:

```bash
python skills/security-scan/assets/validate_findings.py <output-dir>/findings.json
```

No Python: perform the structural self-check in `references/findings-schema.md`'s "Validating"
section, and record `coverage.truncation_notes += ["schema validated inline; python
unavailable"]`.

## 10. Fact-verification (s10)

Spawn one fresh `Agent` per finding in `findings[]`, briefed **verbatim** with the s10 section of
`references/stage-prompts.md` — it checks every citation/claim against source, independent of
s6's verdict. **Never run this stage inline, regardless of finding count** — unlike s4/s6,
s10's value is independence from whoever wrote the finding. Apply each
`VERIFIED`/`CORRECTED`/`REJECTED` result exactly as specified,
recomputing `id` via `assets/finding_id.py` if a correction changes an id input. Either outcome
can break a chain: `REJECTED` removes an id `chains[].steps` may cite (drop or re-scope the
chain); a recomputed `id` needs its `steps` entry updated. Either way, re-derive that chain's own
`id` with `assets/finding_id.py --chain` over the updated `steps` — a stale hash is well-formed
and the validator won't catch it. Re-run `assets/validate_findings.py` and fix every violation
before continuing — only then is `findings.json` final.

## 11. Render (s11)

Render the Markdown report, HTML dashboard, and any PoC pages **from the verified
`findings.json` only**, per the templates and sections in `references/reporting.md`. **No fact
may appear in a rendered artifact that is not present in `findings.json`** — that's what stops
the Markdown, HTML, and PoC pages from disagreeing with each other.

Then persist state per `references/cross-run.md`: copy `findings.json` into a new `run-N/`
directory under `~/.claude/security-scan/<repo-slug>/` and append this run's summary to
`runs.json`.

Report finding counts, severity breakdown, and every output path back to the user in chat.

## Reference

`references/baselines.md` — baseline checklists per repo kind, plus STRIDE + per-threat fields
(s2).
`references/stage-prompts.md` — verbatim s4, s6, and s10 briefs. Read the relevant section before
that stage.
`references/lenses/` — one file per lens (13 total): checklist, HARD GATE (all but `crypto`).
Pass verbatim into that sweep's `Agent` call (s3/s4).
`references/framework-hints-java.md` — Java framework bug-class checklists, applied in s4.
`references/findings-schema.md` — the `findings.json` contract: fields, id derivations, validator
cross-checks (s9).
`references/cross-run.md` — run-context resolution, `repo-slug`, `runs.json`; used by s0/s3/s5/s11.
`references/reporting.md` — s7 dedup rules; s11 Markdown structure, HTML/PoC placeholder maps,
rendering contract, coverage-disclosure requirement.
`assets/finding_id.py` — derives finding/chain `id`s; never by hand.
`assets/validate_findings.py` — validates `findings.json`; run after s9 and after s10.
