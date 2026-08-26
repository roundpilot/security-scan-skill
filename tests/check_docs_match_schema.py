#!/usr/bin/env python3
"""Assert references/findings-schema.md documents every schema property."""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SKILL = os.path.join(ROOT, "skills", "security-scan")
SCHEMA = os.path.join(SKILL, "assets", "findings.schema.json")
DOC = os.path.join(SKILL, "references", "findings-schema.md")


def property_names(node, acc):
    if isinstance(node, dict):
        for key, value in node.get("properties", {}).items():
            acc.add(key)
            property_names(value, acc)
        if "items" in node:
            property_names(node["items"], acc)
    return acc


def main():
    with open(SCHEMA, encoding="utf-8") as fh:
        schema = json.load(fh)
    with open(DOC, encoding="utf-8") as fh:
        prose = fh.read()
    missing = sorted(n for n in property_names(schema, set()) if "`%s`" % n not in prose)
    if missing:
        print("undocumented schema properties:")
        for name in missing:
            print("  - %s" % name)
        return 1
    print("OK: findings-schema.md documents every schema property")
    return 0


if __name__ == "__main__":
    sys.exit(main())
