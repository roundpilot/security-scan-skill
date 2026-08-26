#!/usr/bin/env python3
"""Validate a security-scan findings.json against findings.schema.json.

Usage: python validate_findings.py <findings.json> [schema.json]
Exit:  0 valid | 1 schema violations | 2 execution error
"""
import json
import os
import re
import sys

TYPES = {
    "string": str,
    "object": dict,
    "array": list,
}


def type_ok(value, spec):
    declared = spec.get("type")
    if declared is None:
        return True
    names = declared if isinstance(declared, list) else [declared]
    for name in names:
        if name == "null" and value is None:
            return True
        if name == "boolean" and isinstance(value, bool):
            return True
        if name == "integer" and isinstance(value, int) and not isinstance(value, bool):
            return True
        if name == "number" and isinstance(value, (int, float)) and not isinstance(value, bool):
            return True
        py = TYPES.get(name)
        if py is not None and isinstance(value, py):
            return True
    return False


def walk(value, spec, ptr, errs):
    if not type_ok(value, spec):
        errs.append((ptr, "expected type %s, got %s" % (spec.get("type"), type(value).__name__)))
        return
    if value is None:
        return
    if "enum" in spec and value not in spec["enum"]:
        errs.append((ptr, "%r not in %s" % (value, spec["enum"])))
    if "pattern" in spec and isinstance(value, str):
        if not re.fullmatch(spec["pattern"], value):
            errs.append((ptr, "%r does not match pattern %s" % (value, spec["pattern"])))
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in spec and value < spec["minimum"]:
            errs.append((ptr, "%s below minimum %s" % (value, spec["minimum"])))
        if "maximum" in spec and value > spec["maximum"]:
            errs.append((ptr, "%s above maximum %s" % (value, spec["maximum"])))
    if isinstance(value, dict):
        props = spec.get("properties", {})
        for key in spec.get("required", []):
            if key not in value:
                errs.append((ptr, "missing required property %r" % key))
        if spec.get("additionalProperties") is False:
            for key in value:
                if key not in props:
                    errs.append(("%s/%s" % (ptr, key), "additional property not allowed"))
        for key, sub in props.items():
            if key in value:
                walk(value[key], sub, "%s/%s" % (ptr, key), errs)
    if isinstance(value, list) and "items" in spec:
        for index, item in enumerate(value):
            walk(item, spec["items"], "%s/%d" % (ptr, index), errs)


def cross_checks(doc, errs):
    if not isinstance(doc, dict):
        return
    findings = doc.get("findings") or []
    rejected = doc.get("rejected") or []
    # Only string ids are hashable-safe and schema-valid; a malformed id
    # (e.g. a JSON array/object) is left for walk()'s type check to report
    # rather than crashing this set/dict membership logic on it.
    finding_ids = {f.get("id") for f in findings if isinstance(f, dict) and isinstance(f.get("id"), str)}

    seen = {}
    for label, items in (("findings", findings), ("rejected", rejected)):
        for index, item in enumerate(items):
            if not isinstance(item, dict):
                continue
            fid = item.get("id")
            if not isinstance(fid, str):
                continue
            if fid in seen:
                errs.append(("/%s/%d/id" % (label, index),
                             "duplicate id %r, also at %s" % (fid, seen[fid])))
            else:
                seen[fid] = "/%s/%d" % (label, index)

    for index, chain in enumerate(doc.get("chains") or []):
        if not isinstance(chain, dict):
            continue
        for position, step in enumerate(chain.get("steps") or []):
            if isinstance(step, str) and step not in finding_ids:
                errs.append(("/chains/%d/steps/%d" % (index, position),
                             "dangling finding id %r" % step))

    for index, item in enumerate(rejected):
        if isinstance(item, dict) and item.get("reason_code") == "DUPLICATE_OF":
            target = item.get("duplicate_of")
            if isinstance(target, (str, type(None))) and target not in finding_ids:
                errs.append(("/rejected/%d/duplicate_of" % index,
                             "must reference an existing finding id, got %r" % target))

    coverage = doc.get("coverage")
    if isinstance(coverage, dict):
        planned = coverage.get("chunks_planned")
        completed = coverage.get("chunks_completed")
        if isinstance(planned, int) and isinstance(completed, int) and completed > planned:
            errs.append(("/coverage/chunks_completed",
                         "%d exceeds chunks_planned %d" % (completed, planned)))


def main(argv):
    if len(argv) < 2:
        print("usage: validate_findings.py <findings.json> [schema.json]", file=sys.stderr)
        return 2
    here = os.path.dirname(os.path.abspath(__file__))
    schema_path = argv[2] if len(argv) > 2 else os.path.join(here, "findings.schema.json")
    try:
        with open(argv[1], encoding="utf-8") as fh:
            doc = json.load(fh)
        with open(schema_path, encoding="utf-8") as fh:
            schema = json.load(fh)
    except (OSError, ValueError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2

    errs = []
    known = schema.get("x-known-versions", ["1.0"])
    if isinstance(doc, dict) and isinstance(doc.get("schema_version"), str):
        if doc["schema_version"] not in known:
            errs.append(("/schema_version", "unknown schema_version %r" % doc["schema_version"]))
    walk(doc, schema, "", errs)
    cross_checks(doc, errs)

    if errs:
        for ptr, msg in errs:
            print("%s: %s" % (ptr or "/", msg))
        print("\n%d violation(s)" % len(errs))
        return 1
    print("OK: %d finding(s), %d rejected" % (len(doc.get("findings", [])), len(doc.get("rejected", []))))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
