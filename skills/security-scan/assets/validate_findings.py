#!/usr/bin/env python3
"""Validate a security-scan findings.json against findings.schema.json.

Usage: python validate_findings.py <findings.json> [schema.json]
Exit:  0 valid | 1 schema violations | 2 execution error
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from finding_id import finding_id  # noqa: E402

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
    if "minLength" in spec and isinstance(value, str) and len(value) < spec["minLength"]:
        errs.append((ptr, "%r is shorter than minLength %s" % (value, spec["minLength"])))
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
    # A container that isn't a list (a truthy scalar like 5, or a wrong-type
    # value like "ab") is walk()'s job to report as a type violation, not
    # ours to iterate: enumerate() on a non-iterable scalar raises, and
    # iterating a string/dict yields characters/keys that look like ids.
    findings_raw = doc.get("findings")
    findings_ok = isinstance(findings_raw, list)
    findings = findings_raw if findings_ok else []
    rejected_raw = doc.get("rejected")
    rejected = rejected_raw if isinstance(rejected_raw, list) else []
    # Only string ids are hashable-safe and schema-valid; a malformed id
    # (e.g. a JSON array/object) is left for walk()'s type check to report
    # rather than crashing this set/dict membership logic on it.
    finding_ids = {f.get("id") for f in findings if isinstance(f, dict) and isinstance(f.get("id"), str)}
    rejected_ids = {r.get("id") for r in rejected if isinstance(r, dict) and isinstance(r.get("id"), str)}
    # duplicate_of may legitimately resolve against either set: dedup (s7)
    # runs before adversarial verification / fact-check (s6/s10), so a
    # finding's canonical twin can be collapsed as a duplicate at dedup time
    # and then itself get rejected at verification time, moving its id from
    # findings[] to rejected[]. chain steps deliberately stay findings[]-only
    # below -- a chain step must reference a *live* confirmed finding.
    known_ids = finding_ids | rejected_ids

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

    chains = doc.get("chains")
    if isinstance(chains, list):
        for index, chain in enumerate(chains):
            if not isinstance(chain, dict):
                continue
            steps = chain.get("steps")
            if not isinstance(steps, list):
                continue
            for position, step in enumerate(steps):
                # A dangling verdict needs a trustworthy finding_ids universe;
                # if findings[] itself was malformed, that's walk()'s type
                # violation to report, not license to guess at this one --
                # an empty finding_ids born of corruption would otherwise
                # fabricate a "dangling" claim against every real step.
                if findings_ok and isinstance(step, str) and step not in finding_ids:
                    errs.append(("/chains/%d/steps/%d" % (index, position),
                                 "dangling finding id %r" % step))

    for index, item in enumerate(rejected):
        if not isinstance(item, dict) or item.get("reason_code") != "DUPLICATE_OF":
            continue
        target = item.get("duplicate_of")
        fid = item.get("id")
        if isinstance(target, str) and isinstance(fid, str) and target == fid:
            errs.append(("/rejected/%d/duplicate_of" % index,
                         "duplicate_of must not reference its own id %r" % target))
        elif findings_ok and isinstance(target, (str, type(None))) and target not in known_ids:
            errs.append(("/rejected/%d/duplicate_of" % index,
                         "must reference an existing finding id, got %r" % target))

    for index, item in enumerate(findings):
        if not isinstance(item, dict) or not isinstance(item.get("file"), str):
            continue
        hashes = item.get("cited_file_hashes")
        if not isinstance(hashes, list) or not any(
                isinstance(h, dict) and h.get("path") == item["file"] for h in hashes):
            errs.append(("/findings/%d/cited_file_hashes" % index,
                         "cited_file_hashes does not include file %r" % item["file"]))

    for index, item in enumerate(findings):
        if not isinstance(item, dict):
            continue
        fid, path, cwe, symbol = (item.get(k) for k in ("id", "file", "cwe", "sink_symbol"))
        if not (isinstance(fid, str) and re.fullmatch(r"[0-9a-f]{16}(-[0-9]+)?", fid) and isinstance(path, str)
                and isinstance(cwe, (str, type(None))) and isinstance(symbol, str) and symbol):
            continue  # walk() reports the malformed field
        try:
            expected = finding_id(path, cwe or "", symbol)
        except UnicodeError as exc:
            errs.append(("/findings/%d/id" % index, "id inputs cannot be hashed: %s" % exc))
            continue
        if fid[:16] != expected:
            errs.append(("/findings/%d/id" % index, "%r does not recompute from (file, cwe, sink_symbol): expected %r"
                         % (fid, expected)))

    for index, item in enumerate(findings):
        if isinstance(item, dict) and "commit" in item and "secret_hash8" not in item:
            errs.append(("/findings/%d" % index, "missing required property 'secret_hash8' (finding has commit)"))

    # fields new in 1.2 are optional in the schema so 1.1 documents stay valid
    if doc.get("schema_version") == "1.2":
        run = doc.get("run")
        if isinstance(run, dict) and "fixed" not in run:
            errs.append(("/run", "missing required property 'fixed'"))
        cov = doc.get("coverage")
        for key in ("deep_dived_total", "attack_surface_total"):
            if isinstance(cov, dict) and key not in cov:
                errs.append(("/coverage", "missing required property %r" % key))

    coverage = doc.get("coverage")
    if isinstance(coverage, dict):
        planned = coverage.get("chunks_planned")
        completed = coverage.get("chunks_completed")
        if isinstance(planned, int) and isinstance(completed, int) and completed > planned:
            errs.append(("/coverage/chunks_completed",
                         "%d exceeds chunks_planned %d" % (completed, planned)))


def main(argv):
    # a narrow stdout (cp1252 on a Windows pipe) cannot carry arbitrary ids or paths
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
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
