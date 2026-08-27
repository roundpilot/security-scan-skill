#!/usr/bin/env python3
"""Assert rendered artifacts agree with findings.json."""
import collections
import json
import os
import sys


def main(argv):
    if len(argv) != 4:
        print("usage: check_report_matches_json.py <findings.json> <report.md> <report.html>", file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8") as fh:
        doc = json.load(fh)
    md = open(argv[2], encoding="utf-8").read()
    html = open(argv[3], encoding="utf-8").read()

    problems = []
    total = len(doc["findings"])
    tiers = collections.Counter(f["severity"]["overall"] for f in doc["findings"])

    for name, text in (("markdown", md), ("html", html)):
        if "{{" in text:
            problems.append("%s still contains an unreplaced {{PLACEHOLDER}}" % name)
        if str(total) not in text:
            problems.append("%s does not state the total finding count (%d)" % (name, total))
        for tier, count in tiers.items():
            if str(count) not in text:
                problems.append("%s does not state the %s count (%d)" % (name, tier, count))

    if problems:
        for line in problems:
            print(line)
        return 1
    print("OK: %d findings agree across json, markdown, and html" % total)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
