# Release notes

## v1.3 (2026-11-30)

- Scans cover only the files git tracks or would add.
- Git-ignored files, such as a local `.env`, are never opened.
- Git history of ignored files is still checked for committed secrets.
- Tracked files that match an ignore pattern are searched as well.
- `build/` is scanned unless a build manifest sits beside it.
- Test app adds a deploy-script token and a git-ignored `.env` decoy.

## v1.2.1 (2026-11-30)

- Inline Python runs with `-I`, so planted modules never load.
- `git status` skips submodules, whose own git config goes unchecked.
- README and banner state Claude Code only; installer pinned to `claude-code`.

## v1.2 (2026-11-30)

- Scanned code is treated as data: never run, built or installed.
- Agents ignore instructions in the target and flag them as `INJECTION:` lines.
- The final summary lists every `INJECTION:` line for review.
- A git-config check runs before any git command in the target.
- `git status` runs without optional locks, so it never rewrites the index.

## v1.1 (2026-11-05)

- Roughly halves token use without weakening verification.
- Agents read their briefs by path instead of receiving them inline.
- s6 and s10 verify findings in batched groups of up to five.
- A script renders the Markdown and HTML reports from `findings.json`.
- Re-scans skip re-verifying findings whose cited files are unchanged.
- Credentials in snippets and reports are replaced with `[REDACTED]`.
- Schema 1.1 adds `sink_symbol`, `cited_file_hashes`, `apparently_fixed` and `s10_skipped_unchanged`.
- Every finding id is checked against the inputs it was derived from.
- Report paths that are symlinks are refused.
- Requires Python 3.7 or later.

## v1.0 (2026-08-27)

- First release: an 11-stage agentic SAST pipeline inside Claude Code.
- `findings.json` is the single source of truth for every report.
- Markdown report, HTML dashboard and PoC pages are rendered from it.
- Two adversarial passes: s6 tests exploitability, s10 checks the cited code exists.
- 13 specialist lenses, 11 with a HARD GATE against false positives.
- Stable finding ids from objective inputs, so defects are recognised across runs.
- Cross-run memory skips known findings and targets coverage gaps.
- Needs only Python 3: no scanner, packages or second API key.
- Derived from visa/visa-vulnerability-agentic-harness under Apache License 2.0.
