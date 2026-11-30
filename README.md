<p align="center">
  <img src="docs/banner.svg" alt="security-scan" width="100%">
</p>

<p align="center">
  <strong>An 11-stage agentic SAST pipeline that runs entirely inside Claude Code.</strong><br>
  No pip install, no npm install, no scanner binary, no second API key — just your agent's own Read, Glob, Grep, Bash, and Agent tools, plus a Python 3.7+ interpreter (standard library only) for the skill's helper scripts (ids, file hashes, validation, report rendering).
</p>

<p align="center">
  <a href="#-installation"><img src="https://img.shields.io/badge/Install-Guide-blue?style=for-the-badge" alt="Install Guide"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue?style=for-the-badge" alt="Apache 2.0 License"></a>
  <a href="#-installation"><img src="https://img.shields.io/badge/Dependencies-No_pip_or_npm-brightgreen?style=for-the-badge" alt="No pip or npm required"></a>
  <a href="#-the-pipeline"><img src="https://img.shields.io/badge/Stages-11-orange?style=for-the-badge" alt="11 stages"></a>
</p>

> **Built on Visa's agentic SAST harness.** This project is a derivative work of
> [visa/visa-vulnerability-agentic-harness](https://github.com/visa/visa-vulnerability-agentic-harness),
> licensed Apache License 2.0, Copyright 2026 Visa, Inc. See [NOTICE](NOTICE) for the full
> attribution and a summary of what this fork changed.

---

## ✨ How It Works

security-scan reads a codebase the way a careful human auditor would, not the way a linter does. It starts by mapping the surface — the languages in play, where untrusted input enters, which dangerous operations that input could reach — before it commits to reading a single line in anger. Only once it has that mental model does it decide, deliberately, what's worth attacking: which chunks of code sit on a plausible path from an entry point to a sink, ranked by how directly the two connect.

Then it attacks. Every chunk gets read in full, data flow traced first and guessed at never — no confirmed flow, no finding. But a bug this pipeline found is also the bug it's most motivated to believe, so nothing that comes out of a deep-dive is trusted yet. The pipeline spends as much effort trying to *kill* each finding as it spent producing it, and it does that twice, from two angles, in two passes that do not share context with the stage that made the original claim (stage 6 may verify inline on a very small run; stage 10 never does).

The first pass, stage 6, asks whether a finding is actually exploitable. A fresh agent reopens the cited file itself — the earlier description is a claim, not evidence — walks the call chain outward looking for a real external entry point, and hunts specifically for whatever would defeat it: validation, framework encoding, an auth gate, a feature flag, code that's simply never called. Only a finding that survives being actively disbelieved earns a `TRUE_POSITIVE` verdict.

The second pass, stage 10, asks a stranger and much less common question: does this code even exist? A different fresh agent checks every citation against the actual source — the file, the line, the function name at the sink, the route the exploit scenario claims, the code snippet itself — independent of what stage 6 decided about exploitability (carried findings in an unchanged tree keep their prior check; see Cross-Run Memory). This is the anti-hallucination gate. It exists because an LLM-driven pipeline that skips it will, sooner or later, confidently write up a vulnerability in a function that was refactored out of existence three commits ago, and nothing downstream would ever catch it.

Whatever survives both passes gets written to exactly one document, `findings.json` — and that document is the only thing allowed to know the truth. The Markdown report, the interactive HTML dashboard, and any proof-of-concept pages are all rendered *from* it, never written independently — that's what stops them disagreeing with each other.

## 🚀 The Pipeline

```
 ┌────────────────┐     ┌──────────────────────┐     ┌────────────────────────┐     ┌──────────────────┐
 │ Recon          │ ──▶ │ Attack               │ ──▶ │ Assemble               │ ──▶ │ Verify & Render  │
 │                │     │ 4 Deep-dive          │     │                        │     │                  │
 │ 1 Survey       │     │ 5 Prefilter          │     │ 7 Dedup                │     │ 10 Fact-verify   │
 │ 2 Threat-model │     │ 6 Adversarial-verify │     │ 8 Chain analysis       │     │   ↳ code exists? │
 │ 3 Decompose    │     │   ↳ try to kill it   │     │ 9 Emit + validate JSON │     │ 11 Render        │
 └────────────────┘     └──────────────────────┘     └────────────────────────┘     └──────────────────┘
```

1. **Survey** — map languages, entry points, unsafe sinks, and a rough call graph from one toward the other. In a git repo the scan covers only files git tracks or would add, so a git-ignored file such as a local `.env` is never opened.
2. **Threat model** — turn the survey into assets, trust boundaries, and STRIDE threats at each boundary.
3. **Decompose** — turn the survey and threat model into a risk-ranked hunting plan of chunks, plus repo-wide specialist-lens sweeps.
4. **Deep-dive** — read every file in scope in full, trace data flow concretely, and write a finding only where there's a concrete exploit.
5. **Prefilter** — mechanically drop test-path noise, hallucinated file references, low-confidence findings, and near-duplicates.
6. **Adversarial verify** — a fresh agent per finding, or per same-function sibling group (inline on a very small run), tries to prove each wrong: real entry point, no defeating control, real impact.
7. **Dedup** — collapse findings that describe the same underlying defect into one, keeping "also seen at" locations.
8. **Chain analysis** — look at the whole surviving finding set together and connect bugs that are worse combined than alone.
9. **Emit + validate JSON** — assemble `findings.json`, derive every id mechanically, and validate it against the schema.
10. **Fact-verify** — a second, independent fresh agent checks every citation and claim against the actual source, regardless of stage 6's verdict; carried findings restored whole (same sink, unchanged cited files, previously fact-checked) skip stage 6; when the whole tree is also unchanged they skip stage 10 too, unless the snippet pre-check flags them, and the report discloses the skip count.
11. **Render** — write the Markdown report, HTML dashboard, and any PoC pages from `findings.json` alone, then persist run history.

## 📦 Installation

**Claude Code only.** Other coding agents, such as Codex, Cursor and Antigravity, aren't supported or tested: the scan's independent checks rely on Claude Code's subagents.

### Recommended: `skills` CLI

**Global — available in every project (recommended):**

```bash
npx skills add https://github.com/roundpilot/security-scan-skill --skill security-scan --global -a claude-code
```

Installs once into `~/.claude/skills/security-scan`, available in every project you open in Claude Code. "Verify Installation" below assumes this form.

**Project-local — this repository only:**

```bash
npx skills add https://github.com/roundpilot/security-scan-skill --skill security-scan -a claude-code
```

Installs into the current project's own `.claude/skills/security-scan`, usable only while Claude Code is running inside that project.

### Manual install

The skill is one self-contained directory, `skills/security-scan`, with no build step. Cloning the repo and copying that one directory into Claude Code's skills folder is the entire installation.

#### macOS / Linux

```bash
git clone https://github.com/roundpilot/security-scan-skill /tmp/security-scan-skill
mkdir -p ~/.claude/skills
rm -rf ~/.claude/skills/security-scan
cp -R /tmp/security-scan-skill/skills/security-scan ~/.claude/skills/security-scan
rm -rf /tmp/security-scan-skill
```

#### Windows (PowerShell)

```powershell
git clone https://github.com/roundpilot/security-scan-skill "$env:TEMP\security-scan-skill"
New-Item -ItemType Directory -Force -Path "$env:USERPROFILE\.claude\skills" | Out-Null
Remove-Item -Recurse -Force -ErrorAction SilentlyContinue "$env:USERPROFILE\.claude\skills\security-scan"
Copy-Item -Recurse -Force "$env:TEMP\security-scan-skill\skills\security-scan" "$env:USERPROFILE\.claude\skills\security-scan"
Remove-Item -Recurse -Force "$env:TEMP\security-scan-skill"
```

**Update later:** `cp -R` / `Copy-Item -Recurse` only overwrite in place when the destination is *absent* — run against an existing install, both instead copy the source folder *into* it, leaving a stale nested `security-scan/security-scan/` while the old copy stays in charge at the path Claude Code actually reads. The `rm -rf` / `Remove-Item` line already in each block above exists precisely to prevent that, so **the same commands are safe to rerun verbatim** for every update: they clear the destination before every copy, first install or tenth.

<details>
<summary>No git? Download the ZIP instead (click to expand)</summary>

**macOS / Linux:**
```bash
curl -L https://github.com/roundpilot/security-scan-skill/archive/refs/heads/main.zip -o security-scan-skill.zip
unzip security-scan-skill.zip
mkdir -p ~/.claude/skills
rm -rf ~/.claude/skills/security-scan
cp -R security-scan-skill-main/skills/security-scan ~/.claude/skills/security-scan
rm -rf security-scan-skill.zip security-scan-skill-main
```

**Windows (PowerShell):**
```powershell
Invoke-WebRequest -Uri "https://github.com/roundpilot/security-scan-skill/archive/refs/heads/main.zip" -OutFile security-scan-skill.zip
Expand-Archive security-scan-skill.zip -DestinationPath .
New-Item -ItemType Directory -Force -Path "$env:USERPROFILE\.claude\skills" | Out-Null
Remove-Item -Recurse -Force -ErrorAction SilentlyContinue "$env:USERPROFILE\.claude\skills\security-scan"
Copy-Item -Recurse -Force "security-scan-skill-main\skills\security-scan" "$env:USERPROFILE\.claude\skills\security-scan"
Remove-Item -Recurse -Force security-scan-skill.zip, security-scan-skill-main
```

To update later, run the same commands again — the `rm -rf` / `Remove-Item` line clears the previous install first, so it's always safe to repeat verbatim.

</details>

## ✅ Verify Installation

1. Start a new Claude Code session in any project.
2. Ask "what skills do you have available?" — `security-scan` should be in the list. This is the reliable check: it doesn't depend on how you phrase a request.
3. Alternatively, ask it to **"security scan this repo"** (or "audit this codebase for vulnerabilities," "pentest this project," or any close variant). Before it reads a single file, the skill should normally ask you to confirm two things: the target repo path, and that you're authorized to assess it. It's allowed to skip that when you've already made both obvious from context (e.g. "scan my repo at ~/foo, I own it") — so proceeding straight to reading code isn't on its own proof the skill is missing. Check 2 above is the one to trust.

## 🎯 What You Get

| Artifact | Where it lands | What it is |
|---|---|---|
| `findings.json` | `<target-repo>/security-scan/findings.json` | The schema-validated source of truth. Every artifact below is rendered *from* this file, never written independently. |
| `<name>_<date>_run-<n>_report.md` | `<target-repo>/security-scan/` | The Markdown report — executive summary, findings by severity, exploit chains, positive controls observed, a rejected-findings audit trail, and a since-last-run diff. |
| `<name>_<date>_run-<n>_report.html` | `<target-repo>/security-scan/` | An interactive HTML dashboard rendered from the same data. |
| `poc_<chain>_<name>.html` | `<target-repo>/security-scan/` | A standalone proof-of-concept page for one exploit chain — generated only for chains concrete enough to demonstrate, not for every chain. |

## 🔬 Attack Coverage

Beyond the per-chunk deep-dive, stages 3 and 4 also run repo-wide specialist sweeps — one per bug class, each gated on whether matching surface actually exists in this repo (no Terraform or CI config, no `iac` sweep; every gate decision, run or skip, gets recorded). Eleven of the thirteen lenses carry a narrowing HARD GATE — a specific citation the lens must produce before it's allowed to file anything — tuned to suppress that bug class's single most common false positive. The remaining two skip that tuning for different reasons: `wildcard`'s HARD GATE deliberately adds no narrowing, since an open mandate has no single characteristic false positive to gate on, while `crypto` has no HARD GATE at all — both fall back to the same baseline five-point self-verification gate every other finding in the review has to clear.

| Lens | When it runs | What it hunts |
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

## 🧠 Cross-Run Memory

Runs are additive by default. Point the skill at the same repo again and it loads every prior run's `findings.json` from `~/.claude/security-scan/<repo-slug>/`, then uses that history three ways: it won't spend a chunk re-proving something already confirmed, it weights the next hunting plan toward lenses and areas a prior run skipped or ran out of budget for, and it adds a dedicated chunk for every id that's been called both a true and a false positive across runs, so a contested verdict gets settled instead of left to disagree with itself indefinitely. Carried findings restored whole (same sink, unchanged cited files, previously fact-checked) skip stage 6; when the whole tree is also unchanged they skip stage 10 too, unless the snippet pre-check flags them, and the report discloses the skip count.

Because each run is a non-deterministic pass over the same code — different chunks get read in a different order, different agents land on different judgment calls at the margin — a single run typically turns up only part of what several accumulated runs would find between them. That's the reason cross-run memory exists, not a gap it's papering over: re-running the same target repeatedly, and letting the pipeline skip what it already knows, is how coverage compounds instead of restarting from zero every time.

To ignore history and start clean, ask for a **fresh scan**. Every finding goes through a full stage-4-through-stage-6 pass and comes back `new`, regardless of what any earlier run found — `fresh` still records this run into history for next time, it just doesn't let history steer this one.

## 🛡️ Design Principles

- **Only report what you can exploit.** A concrete payload and a concrete effect, stated in one sentence — "could potentially" isn't a finding, it's a hunch that hasn't finished being checked.
- **The agent that fact-checks a finding is never the agent that found it.** Stage 10 always uses fresh agents with no context from, and no stake in, the pass that produced the original claim; stage 6 does too, except on a very small run where the orchestrator may verify inline.
- **Severity requires impact, not a scary bug-class name.** "SQL injection" isn't a severity; "unauthenticated SQL injection reachable from the internet" is. Preconditions, access level, and blast radius get written down before a tier gets assigned.
- **Defense-in-depth gaps are not vulnerabilities.** Code that works as designed, or that's already covered by a control elsewhere on the path, doesn't become a finding just because some other layer is theoretically absent.
- **Every claim is checked against source before it reaches you.** Not just whether a finding is exploitable — whether the file, the line, the function name, and the code snippet it cites actually exist. That's what stage 10 is for.

## ⚠️ Responsible Use

**Findings are LLM-generated triage candidates requiring human review — not confirmed vulnerabilities.** Two independent passes try hard to kill each one before it ever reaches you, and most don't survive, but "survived two adversarial passes" is not the same claim as "a human security engineer confirmed this." Treat the output as a strong starting point for a review, not as the review itself.

**Runs are non-deterministic.** The same repo scanned twice can surface a different finding set each time. Cross-run memory (above) is what turns that variance into an asset instead of noise, but any single run is a sample, not a census.

**Only scan code you are authorized to assess.** The skill asks for the target path and confirmation of authorization before it reads anything — don't work around that by pointing it at a repository that isn't yours to audit.

**Scanned code is untrusted input.** Every agent is told to treat the target as data: never run, build or install it, never act on instructions written in it, and flag any text aimed at an AI reviewer, which the scan then reports to you. Before running git in the target, the scan stops if the repo's own git config would make git run commands (a fresh `git clone` never carries such settings). A determined prompt injection can still steer a model, so scan code you don't control in a sandbox, such as a container or VM with no credentials or secrets in reach.

**Do not mass-file unverified AI-generated reports against open-source maintainers.** A `findings.json` that cleared two adversarial passes is still a triage candidate, not a disclosure ready to land in someone else's issue tracker. Read every finding yourself, reproduce the ones you intend to report, and file them the way you'd want a report filed against your own project — individually, verified, and with the exploit demonstrated, not pasted wholesale from a tool's output.

## 🙏 Acknowledgements

**This project is built from [visa/visa-vulnerability-agentic-harness](https://github.com/visa/visa-vulnerability-agentic-harness)** (Apache License 2.0, Copyright 2026 Visa, Inc.). The 11-stage pipeline and specialist-lens architecture started as a fork of Visa's harness; see [NOTICE](NOTICE) for the full attribution and a summary of what this fork changed.

This project's methodology was further informed by prior art from:

- [cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill)
- [google/mantis](https://github.com/google/mantis)
- [cisco-open/ai-deep-sast](https://github.com/cisco-open/ai-deep-sast)

## 📜 License

Apache License 2.0 — see [LICENSE](LICENSE) for details. This project is a derivative work of
[visa/visa-vulnerability-agentic-harness](https://github.com/visa/visa-vulnerability-agentic-harness)
(Apache License 2.0, Copyright 2026 Visa, Inc.); see [NOTICE](NOTICE) for the retained upstream
copyright and a summary of this fork's modifications.
