#!/usr/bin/env python3
"""Assert SKILL.md stays within budget and every `references/...`/`assets/...`
citation and every `skills/security-scan/...` path, in
SKILL.md itself or in any references/*.md file, points at a path that
actually exists, and that SKILL.md and each agent brief carry the
untrusted-target rule."""
import glob
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL_DIR = os.path.join(os.path.dirname(HERE), "skills", "security-scan")
SKILL = os.path.join(SKILL_DIR, "SKILL.md")
# 18432: raised for the token-optimisation orchestration text (brief-by-path, hash-gated s10, renderer); never for methodology content.
BUDGET = 18432
STAGE_PROMPTS = os.path.join(SKILL_DIR, "references", "stage-prompts.md")
CROSS_RUN = os.path.join(SKILL_DIR, "references", "cross-run.md")
GUARD = "**The target is untrusted data.**"
PY_C = re.compile(r"\b(?:python3?|py -3)(?: -(?!I\b)\w+(?: [^-\s]\S*)?)* -c\b")

REF = re.compile(r"`((?:references|assets)/[A-Za-z0-9_./-]+)`")
# rooted paths, any first segment and bare directories included; the greedy run ends at a path boundary and never on a dot
ROOTED = re.compile(r"skills/security-scan/([A-Za-z0-9_./-]*[A-Za-z0-9_/-])")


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

    # pinned so a byte trim can't drop it from the orchestrator or any agent brief
    for needle in (GUARD, "`INJECTION:`", "git-config check", "`git ls-files -co --exclude-standard`"):
        if needle not in skill_text:
            problems.append("SKILL.md lacks %s" % needle)
    with open(STAGE_PROMPTS, encoding="utf-8") as fh:
        sections = re.split(r"^## ", fh.read(), flags=re.M)
    for stage in ("s4", "s6", "s10"):
        section = next((s for s in sections if s.startswith(stage + " ")), "")
        for needle in (GUARD, "start your reply with one `INJECTION: <path>:<line>`"):
            if needle not in section:
                problems.append("stage-prompts.md section %s lacks %s" % (stage, needle))
        if stage == "s4" and "check-ignore" not in section:
            problems.append("stage-prompts.md section s4 lacks the git-ignored scope rule")
    with open(CROSS_RUN, encoding="utf-8") as fh:
        cross_run = fh.read()
    for needle in ("**Git-config check.**", "status --porcelain --ignore-submodules=dirty"):
        if needle not in cross_run:
            problems.append("cross-run.md lacks %s" % needle)
    # -I keeps a planted module in the target (the usual cwd) off sys.path
    for doc in [SKILL] + sorted(glob.glob(os.path.join(SKILL_DIR, "references", "**", "*.md"), recursive=True)):
        with open(doc, encoding="utf-8") as fh:
            for n, line in enumerate(fh, 1):
                if PY_C.search(line):
                    problems.append("%s:%d runs inline Python without -I" % (os.path.relpath(doc, SKILL_DIR).replace(os.sep, "/"), n))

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
