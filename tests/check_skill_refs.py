#!/usr/bin/env python3
"""Assert SKILL.md stays within budget and every `references/...`/`assets/...`
citation and every `skills/security-scan/(references|assets)/...` path, in
SKILL.md itself or in any references/*.md file, points at a path that
actually exists."""
import glob
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL_DIR = os.path.join(os.path.dirname(HERE), "skills", "security-scan")
SKILL = os.path.join(SKILL_DIR, "SKILL.md")
# 18432: raised for the token-optimisation orchestration text (brief-by-path, hash-gated s10, renderer); never for methodology content.
BUDGET = 18432

REF = re.compile(r"`((?:references|assets)/[A-Za-z0-9_./-]+)`")
# rooted paths sit mid-span or in fenced commands; the last char is never a dot, so prose punctuation stays out
ROOTED = re.compile(r"skills/security-scan/((?:references|assets)/[A-Za-z0-9_./-]*[A-Za-z0-9_/-])")


def check_refs(path, problems):
    """Verify every `references/...`/`assets/...` citation in path exists on
    disk, appending one problem per bad citation, labelled with path's name
    relative to SKILL_DIR so a failure says which file carried it."""
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    label = os.path.relpath(path, SKILL_DIR).replace(os.sep, "/")
    for rel in sorted(set(REF.findall(text)) | set(ROOTED.findall(text))):
        if not os.path.exists(os.path.join(SKILL_DIR, rel)):
            problems.append("%s cites a path that does not exist: %s" % (label, rel))
    return text


def main():
    problems = []

    # Byte budget and stage-mention checks are properties of SKILL.md alone.
    size = os.path.getsize(SKILL)
    if size > BUDGET:
        problems.append("SKILL.md is %d bytes, over the %d-byte budget" % (size, BUDGET))

    skill_text = check_refs(SKILL, problems)

    for stage in ["s%d" % n for n in range(1, 12)]:
        if stage not in skill_text:
            problems.append("stage %s is not mentioned" % stage)

    # references/*.md files cite `references/...`/`assets/...` paths too
    # (e.g. the HTML/PoC templates, the schema) that SKILL.md itself may not
    # name directly -- scan those as well so trimming a citation out of
    # SKILL.md can't silently drop mechanical coverage of the path it named.
    for ref_doc in sorted(glob.glob(os.path.join(SKILL_DIR, "references", "*.md"))):
        check_refs(ref_doc, problems)

    if problems:
        for line in problems:
            print(line)
        return 1
    print("OK: SKILL.md is %d/%d bytes and every cited path (SKILL.md + references/*.md) exists" % (size, BUDGET))
    return 0


if __name__ == "__main__":
    sys.exit(main())
