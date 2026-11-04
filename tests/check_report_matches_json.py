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
    info = ", %d informational" % tiers["informational"] if tiers["informational"] else ""
    # the exact strings render_report.py emits, so a stray digit elsewhere cannot pass
    expected = [("markdown", md, "\n%d finding(s): %d critical, %d high, %d medium, %d low%s; %d exploit chain(s); "
                 "%d candidate(s) rejected" % (total, tiers["critical"], tiers["high"], tiers["medium"],
                                               tiers["low"], info, len(doc["chains"]), len(doc["rejected"]))),
                ("html", html, 'id="stat-total">%d<' % total)]
    expected += [("html", html, 'id="stat-%s">%d<' % (tier, tiers[tier])) for tier in ("critical", "high", "medium", "low")]

    for name, text in (("markdown", md), ("html", html)):
        if "{{" in text:
            problems.append("%s still contains an unreplaced {{PLACEHOLDER}}" % name)
    for name, text, want in expected:
        if want not in text:
            problems.append("%s does not contain %r" % (name, want))

    if problems:
        for line in problems:
            print(line)
        return 1
    print("OK: %d findings agree across json, markdown, and html" % total)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
