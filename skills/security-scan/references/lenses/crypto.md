# crypto lens

*Modified from [visa/visa-vulnerability-agentic-harness](https://github.com/visa/visa-vulnerability-agentic-harness) (Apache License 2.0, Copyright 2026 Visa, Inc.). See NOTICE for details.*

You are reviewing the cryptography, key-handling, and security-protocol surfaces of this codebase.
Target weaknesses an attacker can exploit mathematically or by abusing protocol negotiation — not
generic "uses MD5 somewhere" hygiene items.

Where to look first (non-exhaustive — reason beyond this list):
- Secret/HMAC/token equality checks done with `==` / `equals` / `memcmp` instead of a constant-time
  comparator — early-exit leaks match length.
- Signature/JWT verification that reads the algorithm or key-id from the token itself and trusts it
  (alg=none, HS↔RS key confusion, kid path traversal).
- Symmetric encryption where the IV/nonce is constant, predictable, or derived from data the
  attacker can replay (GCM nonce reuse = full key compromise of authenticity).
- Security-relevant randomness drawn from non-CSPRNG sources (`Math.random`, `rand()`, `Random()`,
  `random.random`) for tokens, IVs, keys, OTPs, reset codes.
- TLS / signature verification that is wired up but not enforced — empty trust managers, hostname
  checks returning `true`, verify result ignored.
- Hard-coded keys, salts, or passphrases in source or config; key bytes written to logs or error
  messages.
