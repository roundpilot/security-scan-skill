#!/usr/bin/env python3
"""Derive stable security-scan finding ids and chain ids.

The finding id deliberately excludes line numbers so a finding survives the
file being edited. See references/cross-run.md.

Usage:
    finding_id.py <path> <vuln_class> <cwe|-> <sink_symbol>
        Print a finding id: 16 lowercase hex chars derived from those four
        inputs. See finding_id().

    finding_id.py --chain <step_id> [<step_id> ...]
        Print a chain id: 16 lowercase hex chars derived from an ordered
        sequence of finding ids. See chain_id().

    finding_id.py -- <path> <vuln_class> <cwe|-> <sink_symbol>
        End-of-options marker (POSIX convention). Forces the four-argument
        finding form on the arguments that follow, taken verbatim with no
        flag interpretation. Use this whenever <path> could otherwise be
        misread as a flag -- most importantly when <path> is literally
        "--chain".

Mode selection is purely positional, not semantic: argv[1] == "--chain"
always selects chain mode, and argv[1] == "--" always forces finding mode
on the four arguments after it. A <path> that is literally "--chain",
passed to the bare four-argument form, IS silently reinterpreted as chain
mode -- that is a real collision, not a hypothetical one, since this tool
is run against untrusted and adversarial repositories, where "unlikely" is
not "impossible". Pass such a path after "--" to disambiguate:

    finding_id.py -- --chain <vuln_class> <cwe|-> <sink_symbol>

A step id equal to "--chain" in a non-first position of the chain form is
unaffected either way, since only argv[1] is ever inspected for mode
selection.
"""
import hashlib
import sys


def finding_id(path, vuln_class, cwe, sink_symbol):
    """Return 16 lowercase hex chars identifying this defect across runs."""
    normalised = path.replace("\\", "/")
    while normalised.startswith("./"):
        normalised = normalised[2:]
    normalised = normalised.lower()
    cwe = "" if cwe in (None, "", "-") else cwe
    raw = "".join("%d:%s" % (len(field), field)
                  for field in (normalised, vuln_class, cwe, sink_symbol))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def chain_id(step_ids):
    """Return 16 lowercase hex chars identifying this exploit chain across runs.

    A chain's identity is the ordered sequence of findings it comprises: two
    runs that rediscover the same findings in the same order describe the
    same chain and must produce the same chain id -- that is what lets a
    chain carry across runs the way a finding does. Order is significant:
    reordering step_ids yields a different id, which is correct because a
    chain's steps are an ordered attack sequence, not a set.

    Uses the same length-prefixed encoding discipline as finding_id(), so a
    step id containing separator-like characters cannot forge a step
    boundary. The encoded sequence is then prefixed with the literal domain
    separator "chain:" before hashing. This guarantees a chain id can never
    collide with a finding id: without the prefix, a chain whose steps
    happen to length-prefix-encode to the exact same bytes as some finding's
    four length-prefixed fields would hash identically to that finding's id
    (finding_id has no such prefix of its own). With it, the two families'
    hashed inputs always differ by at least the "chain:" prefix.
    """
    encoded = "".join("%d:%s" % (len(step), step) for step in step_ids)
    raw = "chain:" + encoded
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _print_usage():
    print("usage: finding_id.py <path> <vuln_class> <cwe|-> <sink_symbol>", file=sys.stderr)
    print("       finding_id.py --chain <step_id> [<step_id> ...]", file=sys.stderr)
    print("       finding_id.py -- <path> <vuln_class> <cwe|-> <sink_symbol>", file=sys.stderr)
    print("       (use -- when <path> is literally \"--chain\", or otherwise starts with -)", file=sys.stderr)


def main(argv):
    if len(argv) >= 2 and argv[1] == "--":
        rest = argv[2:]
        if len(rest) != 4:
            _print_usage()
            return 2
        print(finding_id(rest[0], rest[1], rest[2], rest[3]))
        return 0
    if len(argv) >= 2 and argv[1] == "--chain":
        steps = argv[2:]
        if not steps:
            _print_usage()
            return 2
        print(chain_id(steps))
        return 0
    if len(argv) != 5:
        _print_usage()
        return 2
    print(finding_id(argv[1], argv[2], argv[3], argv[4]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
