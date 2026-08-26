#!/usr/bin/env python3
"""Derive a stable security-scan finding id.

The id deliberately excludes line numbers so a finding survives the file
being edited. See references/cross-run.md.

Usage: python finding_id.py <path> <vuln_class> <cwe|-> <sink_symbol>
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


def main(argv):
    if len(argv) != 5:
        print("usage: finding_id.py <path> <vuln_class> <cwe|-> <sink_symbol>", file=sys.stderr)
        return 2
    print(finding_id(argv[1], argv[2], argv[3], argv[4]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
