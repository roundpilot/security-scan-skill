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


def _mask_tree(node, mask):
    """Masks strings in place; returns True when anything in the subtree was masked."""
    hit = False
    if isinstance(node, dict):
        for k, v in node.items():
            if isinstance(v, str):
                node[k], n = mask(v)
                hit = hit or n > 0
            elif _mask_tree(v, mask):
                hit = True
    elif isinstance(node, list):
        for i, v in enumerate(node):
            if isinstance(v, str):
                node[i], n = mask(v)
                hit = hit or n > 0
            else:
                h = _mask_tree(v, mask)
                if h and isinstance(v, dict):
                    v["masked"] = True
                hit = hit or h
    return hit


def parse(agent_type, raw):
    from redact import mask_credentials
    text, _ = mask_credentials(raw)
    injection = [mask_credentials(m)[0] for m in INJECTION.findall(raw)]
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
                _mask_tree(parsed, mask_credentials)
                result, status = parsed, "ok"
    elif VERDICT.search(raw):
        status = "ok"
    return {"status": status, "injection": injection, "result": result, "text": text}


def _load(path):
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def record(work_dir, event, info):
    agent_id = info["agent_id"]
    if not isinstance(agent_id, str) or not SAFE_ID.match(agent_id):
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
    rec["description"] = info["description"] or rec.get("description", "")
    if info["transcript_path"]:
        rec["transcript_path"] = info["transcript_path"]
    if info["text"] and (event == "PreToolUse" or not rec["text"]):
        rec.update(parse(info["agent_type"], info["text"]))
    with open(path, "w", encoding="utf-8") as f:
        json.dump(rec, f, indent=2)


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
