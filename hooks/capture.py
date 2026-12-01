#!/usr/bin/env python3
"""Copies security-scan agent reports into the active run's work directory; never prints."""
import json
import os
import re
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "skills", "security-scan", "assets"))

PREFIX = "security-scan:"
JSON_AGENTS = ("security-scan:s4", "security-scan:fix-check")
VERDICT = re.compile(r"^(VERDICT:|VERIFIED\b|CORRECTED:|REJECTED:)", re.M)
FENCE = re.compile(r"```json\s*\n(.*?)\n\s*```", re.S)
INJECTION = re.compile(r"^INJECTION: (.+?)\s*$", re.M)
NOT_READ = re.compile(r"\s*INPUT NOT READ: .+\s*")
SAFE_ID = re.compile(r"^[A-Za-z0-9_-]+$")


def marker_path():
    return os.path.join(os.path.expanduser("~"), ".claude", "security-scan", "active-run.json")


def extract(payload):
    agent_type = payload.get("agent_type")
    if not isinstance(agent_type, str) or not agent_type.startswith(PREFIX):
        return None
    agent_id = payload.get("agent_id")
    if payload.get("hook_event_name") == "PreToolUse":
        text = (payload.get("tool_input") or {}).get("message")
    else:
        text = payload.get("last_assistant_message")
    description = ""
    for task in payload.get("background_tasks") or []:
        if isinstance(task, dict) and task.get("id") == agent_id:
            description = task.get("description") or ""
    return {"agent_type": agent_type, "agent_id": agent_id, "description": description,
            "text": text if isinstance(text, str) else "",
            "transcript_path": payload.get("agent_transcript_path")}


def _mask_result(result, mask_record):
    """Masks a parsed result; each masked record in a top-level list gets "masked": true."""
    out, count = {}, 0
    for k, v in result.items():
        if isinstance(v, list):
            masked, items = 0, []
            for x in v:
                m, n = mask_record(x)
                if n and isinstance(m, dict):
                    m["masked"] = True
                items.append(m)
                masked += n
            m, n = mask_record({k: 0})
            out[next(iter(m))] = items
            count += masked + n
        else:
            m, n = mask_record({k: v})
            out.update(m)
            count += n
    return out, count


def _structural(line, raw_fields):
    """(head, prose, tail) of a `CORRECTED: <field>: ... -> <JSON>` line on a structural field, else None."""
    s = line.strip()
    field, sep, rest = s[len("CORRECTED:"):].partition(":")
    prose, arrow, value = rest.rpartition(" -> ")
    if not (s.startswith("CORRECTED:") and sep and arrow
            and field.strip().strip("`").split(".")[0] in raw_fields):
        return None
    try:
        json.loads(value)
    except (ValueError, RecursionError):
        return None
    head = line.index(s) + len("CORRECTED:") + len(field) + 1
    cut = head + len(prose)
    return line[:head], line[head:cut], line[cut:]


def _mask_reply(raw):
    """Mask an s6/s10 reply like mask_credentials, but keep the field and value of a structural CORRECTED line."""
    from redact import RAW_FIELDS, mask_credentials
    out, run, hit = [], "", 0
    for line in raw.splitlines(keepends=True):
        parts = _structural(line, RAW_FIELDS)
        if parts is None:
            run += line
            continue
        (masked, n), (prose, m) = mask_credentials(run), mask_credentials(parts[1])
        out += [masked, parts[0], prose, parts[2]]
        hit, run = hit + n + m, ""
    masked, n = mask_credentials(run)
    return "".join(out) + masked, hit + n


def parse(agent_type, raw):
    from redact import mask_credentials, mask_record
    text, hit = mask_credentials(raw) if agent_type in JSON_AGENTS else _mask_reply(raw)
    injection = []
    for m in INJECTION.findall(raw):
        masked, n = mask_credentials(m)
        injection.append(masked)
        hit += n
    result, status = None, "unparsed"
    if NOT_READ.fullmatch(raw):
        status = "input-not-read"
    elif agent_type in JSON_AGENTS:
        blocks = FENCE.findall(raw)
        if len(blocks) == 1:
            try:
                parsed = json.loads(blocks[0])
            except ValueError:
                parsed = None
            if isinstance(parsed, dict):
                result, n = _mask_result(parsed, mask_record)
                hit += n
                status = "ok"
    elif VERDICT.search(raw):
        status = "ok"
    return {"status": status, "injection": injection, "result": result, "text": text, "masked": hit > 0}


def _load(path):
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def record(work_dir, event, info):
    agent_id = info["agent_id"]
    if not isinstance(agent_id, str) or not SAFE_ID.fullmatch(agent_id):
        raise ValueError("bad agent_id")
    agents = os.path.join(work_dir, "agents")
    os.makedirs(agents, exist_ok=True)
    path = os.path.join(agents, agent_id + ".json")
    rec = _load(path)
    rec.setdefault("injection", [])
    rec.setdefault("result", None)
    rec.setdefault("text", "")
    rec.setdefault("status", "unparsed")
    rec.setdefault("transcript_path", None)
    rec["type"] = info["agent_type"]
    if info["description"]:
        from redact import mask_credentials
        rec["description"], n = mask_credentials(info["description"])
        rec["masked"] = rec.get("masked", False) or n > 0
    rec.setdefault("description", "")
    rec.setdefault("masked", False)
    if info["transcript_path"]:
        rec["transcript_path"] = info["transcript_path"]
    if info["text"] and (event == "PreToolUse" or not rec["text"]):
        new = parse(info["agent_type"], info["text"])
        new["masked"] = new["masked"] or rec["masked"]
        rec.update(new)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(rec, f, indent=2)
    os.replace(tmp, path)


def main():
    work_dir = None
    try:
        with open(marker_path(), encoding="utf-8") as f:
            marker = json.load(f)
        work_dir = marker["work_dir"]
        payload = json.loads(sys.stdin.read())
        if marker.get("session_id") is not None and payload.get("session_id") != marker["session_id"]:
            return 0
        info = extract(payload)
        if info:
            record(work_dir, payload.get("hook_event_name"), info)
    except FileNotFoundError:
        pass
    except Exception as e:  # never fail the host session
        try:
            if work_dir:
                with open(os.path.join(work_dir, "hook-errors.log"), "a", encoding="utf-8") as f:
                    f.write("%s %s: %s\n" % (time.strftime("%Y-%m-%dT%H:%M:%S"), type(e).__name__, e))
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    main()
    sys.exit(0)
