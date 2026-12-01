# wildcard lens

You are not given a bug class. Every other lens but crypto narrows the search — a named
category, a HARD GATE tuned to that category's characteristic false positive, a list of exactly
where to look first. Here you get the codebase itself and the instruction to break it. The other
twelve sweeps already cover the standard classes; your job is what's left after that — the defect
that doesn't fit any of their categories because nobody who wrote those categories was thinking
about it when they did.

**HARD GATE** — no lens-specific narrowing. Every other lens but crypto adds a bug-class
gate on top of the baseline; this one doesn't, because there's no bug class to gate on. What
applies here is exactly the same five-point self-verification gate every finding in this review
has to clear — REACHABLE, UNMITIGATED, CONCRETE, IN SCOPE, CITED — and the same exclusion rules
A–E, both defined in `agents/s4.md`, unchanged and unwaived. Read them before you file
anything. An open mandate is an invitation to hunt anywhere, not an invitation to relax what
counts as proof once you're there: "this feels wrong" or "this is unusual" is where the hunt
starts, not where the finding ends. If you can't produce the same source_ref/sink_ref, a concrete
payload, and a real reachability chain that a specialist lens would require, drop it — a hunch is
a reason to keep reading, not a line in the report.

Where to look first (non-exhaustive — reason beyond this list):
- The strangest code in the repo, and why it exists: unusually deep nesting, a hand-rolled parser
  or crypto/auth/session routine sitting next to a perfectly good library for the same job, or
  logic duplicated in two or three places with small, unexplained differences between the copies.
  Strange is a signal, not a verdict — read until you understand WHY it's shaped that way, then
  decide whether the shape is a bug.
- Half-finished, experimental, or bolted-on features: a feature flag gating code nobody removed
  after the flag permanently flipped one way; a `v2`/`_new`/`_legacy` file sitting next to the
  thing it was meant to replace; a route or module wired in for one customer or one demo that
  never got pulled back out; a "temporary" workaround comment with no ticket and no removal date.
- API surface vs. UI surface: read the route table, OpenAPI spec, or controller list, then the
  frontend's actual fetch/axios/HTTP-client calls, and diff them. Every server capability the UI
  never exercises is untested by the people who'd normally notice it misbehave. Ask the same
  question of parameters: does a handler accept fields the UI form never sends?
- Undocumented surface: query params, headers, and feature flags read via
  `request.args.get`/`req.query`/`req.headers` (or the language equivalent) that never appear in
  any route doc, OpenAPI file, or frontend call. Read every config/env-var read that gates
  security-relevant behavior for ones that were never meant to be operator-facing.
- Feature combinations nobody designed together: pick two features that each ship independently
  and ask what happens when both are active on the same request — localisation, preview mode, and
  caching; the import pipeline, the plugin system, and webhooks; OAuth login, an admin "log in as"
  impersonation feature, and API keys. Each one alone is fine; check whether the combination was
  ever actually exercised, or just happens to compile.
- Git history as a source, not just current state: reverted commits touching auth, session, or
  crypto code with no follow-up fix; authorization checks left commented out "for now"; secrets
  committed in an earlier commit and later removed from the working tree but not from history.
  `history_leads` in `scan-prep.json` lists those secrets, masked: judge each from its
  `classification` and `context` (you cannot open the value), and report it as `agents/s4.md`
  describes.
- Maximum damage from a low-privilege account: assume the attacker's goal is sabotage, not
  escalation — they already hold the weakest account the app issues. What can that account
  irreversibly delete, corrupt, disable, or lock other users out of, with no admin step in
  between? Separately: what irreversible operation — a delete, a payout, a broadcast, a bulk
  action — could an admin be tricked into triggering via a crafted link, a pre-filled form, or an
  imported file, with no step that actually re-states what's about to happen?
- Environment assumptions baked into the code: that the database is always local (a connection
  string, a file lock, a same-host check); that the system clock is accurate and can't be skewed
  by whoever controls the request (session/token expiry math); that DNS resolves to what the
  operator expects; that the filesystem is case-sensitive or path-separator-consistent everywhere
  it's deployed. Each false assumption is a precondition an attacker can sometimes force.
- What the tests do not cover: read the test suite for what it never sets up, not just what it
  asserts. The input shapes, roles, and states no test ever constructs are the ones the developer
  never mentally modeled — an untested error path, an untested concurrent-request scenario, an
  untested empty-list case are all places reasoning stopped.

Follow rabbit holes. A comment explaining why a piece of code is safe — "safe because X is always
set", "internal caller only", "can't happen in practice" — is a claim, not a fact; open every call
site and check whether X really is always set. A variable named `temp`, `hack`, or `legacy` is
usually true to its name: read every line it touches before moving on.
