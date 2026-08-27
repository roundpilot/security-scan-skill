#!/usr/bin/env python3
"""Assert SKILL.md stays within budget and every path it cites exists."""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL_DIR = os.path.join(os.path.dirname(HERE), "skills", "security-scan")
SKILL = os.path.join(SKILL_DIR, "SKILL.md")
BUDGET = 14336

REF = re.compile(r"`((?:references|assets)/[A-Za-z0-9_./-]+)`")


def main():
    size = os.path.getsize(SKILL)
    with open(SKILL, encoding="utf-8") as fh:
        text = fh.read()

    problems = []
    if size > BUDGET:
        problems.append("SKILL.md is %d bytes, over the %d-byte budget" % (size, BUDGET))
    for rel in sorted(set(REF.findall(text))):
        if not os.path.exists(os.path.join(SKILL_DIR, rel)):
            problems.append("cited path does not exist: %s" % rel)
    for stage in ["s%d" % n for n in range(1, 12)]:
        if stage not in text:
            problems.append("stage %s is not mentioned" % stage)

    if problems:
        for line in problems:
            print(line)
        return 1
    print("OK: SKILL.md is %d/%d bytes and every cited path exists" % (size, BUDGET))
    return 0


if __name__ == "__main__":
    sys.exit(main())
