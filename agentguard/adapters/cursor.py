"""Cursor agent hooks adapter.

Docs (fetched 2026-12-01): https://cursor.com/docs/agent/hooks   (confidence: high)

Config: ``~/.cursor/hooks.json`` (user) or ``<project>/.cursor/hooks.json``:
    {"version": 1, "hooks": {"<event>": [{"command": "...", "timeout": 15, "matcher": "..."}]}}
Common stdin fields: conversation_id, generation_id, hook_event_name, workspace_roots, ...
Output is snake_case: {"permission": "allow|deny|ask", "user_message": ..., "agent_message": ...}.

Events handled here
  beforeShellExecution  {command, cwd}                -> Bash        permission allow/deny/ask
  beforeMCPExecution    {mcp_server_name, tool_name, tool_input (JSON string), url|command}
                                                      -> mcp__<server>__<tool>  allow/deny/ask
  beforeReadFile        {file_path, content}          -> Read        allow/deny only (no ask)
  preToolUse            {tool_name: Shell|Read|Write|Grep|Delete|Task|MCP:<tool>, tool_input}
                                                      -> mapped tool; allow/deny ("ask accepted but
                                                         not enforced" per docs -> ask fallback)
  postToolUse           {tool_name, tool_input, tool_output} -> injection scan + session taint,
                                                         output {"additional_context": ...}
  afterMCPExecution     {mcp_server_name, tool_name, tool_input, result_json} -> taint only (no output)
  afterShellExecution   {command, output}             -> scan only (no output fields documented)
  afterFileEdit         {file_path, edits[]}          -> audit log only (edit already happened)
  stop                  -> no-op

Session taint key: conversation_id.

Notes / uncertainty
  - For permission events, Cursor treats invalid/empty stdout as a block, so this adapter always
    prints a valid object ({"permission": "allow"} when clean or in audit mode).
  - preToolUse ``tool_input`` field names for Write/Delete are not documented; we accept
    file_path / path / target_file. Marked UNVERIFIED.
  - Errors: shell events -> "ask"; other permission events -> "allow" (fail-open, as hook.py).
"""
from __future__ import annotations

import json
import sys

from . import (Decision, ask_fallback, audit_mode, emit, error_reason, evaluate_post, evaluate_pre,
               hook_command, main as _main, parse_json_maybe, read_stdin)

AGENT = "cursor"
PERMISSION_EVENTS = ("beforeShellExecution", "beforeMCPExecution", "beforeReadFile", "preToolUse")
ASK_ENFORCED = ("beforeShellExecution", "beforeMCPExecution")
POST_EVENTS = ("postToolUse", "afterMCPExecution", "afterShellExecution", "afterFileEdit", "stop")
EVENTS = PERMISSION_EVENTS + POST_EVENTS


def _path(ti: dict) -> str:
    for k in ("file_path", "path", "target_file", "filePath"):
        if isinstance(ti.get(k), str) and ti[k]:
            return ti[k]
    return ""


def map_pre_tool(name: str, ti: dict) -> tuple[str, dict]:
    """Cursor preToolUse tool type -> AgentGuard tool model."""
    ti = parse_json_maybe(ti)
    if name == "Shell":
        return "Bash", {"command": str(ti.get("command", ""))}
    if name in ("Read", "Grep"):
        out = {"file_path": _path(ti)} if _path(ti) else {}
        if name == "Grep" and isinstance(ti.get("pattern"), str):
            out["pattern"] = ti["pattern"]
        return name, out
    if name in ("Write", "Delete"):  # Delete treated as a write (zones: readonly forbids it)
        out = {"file_path": _path(ti)}
        for k in ("content", "contents", "new_string", "code_edit"):
            if isinstance(ti.get(k), str):
                out["content"] = ti[k]
                break
        return "Write", out
    if name.startswith("MCP:"):
        return f"mcp__cursor__{name[4:]}", ti
    if "web" in name.lower():
        return ("WebSearch" if "search" in name.lower() else "WebFetch"), ti
    return name, ti


def _permission(event: str, d: Decision | None) -> dict:
    if d is None:
        return {"permission": "allow"}
    decision = d.decision
    if decision == "ask" and event not in ASK_ENFORCED:
        decision = ask_fallback()
    out = {"permission": decision, "user_message": d.reason}
    if event != "beforeReadFile":
        out["agent_message"] = d.reason
    return out


def _handle(event: str, p: dict) -> dict | None:
    sid = p.get("conversation_id")
    if event == "beforeShellExecution":
        return _permission(event, evaluate_pre("Bash", {"command": str(p.get("command", ""))}, sid))
    if event == "beforeMCPExecution":
        tool = f"mcp__{p.get('mcp_server_name') or 'unknown'}__{p.get('tool_name', '')}"
        return _permission(event, evaluate_pre(tool, parse_json_maybe(p.get("tool_input")), sid))
    if event == "beforeReadFile":
        return _permission(event, evaluate_pre("Read", {"file_path": str(p.get("file_path", ""))}, sid))
    if event == "preToolUse":
        tool, ti = map_pre_tool(str(p.get("tool_name", "")), p.get("tool_input"))
        return _permission(event, evaluate_pre(tool, ti, sid))
    if event == "postToolUse":
        tool, ti = map_pre_tool(str(p.get("tool_name", "")), p.get("tool_input"))
        r = evaluate_post(tool, ti, p.get("tool_output"), sid)
        return {"additional_context": r.message} if r and not audit_mode() else None
    if event == "afterMCPExecution":
        tool = f"mcp__{p.get('mcp_server_name') or 'unknown'}__{p.get('tool_name', '')}"
        evaluate_post(tool, parse_json_maybe(p.get("tool_input")), p.get("result_json"), sid)
        return None
    if event == "afterShellExecution":
        evaluate_post("Bash", {"command": str(p.get("command", ""))}, p.get("output"), sid)
        return None
    if event == "afterFileEdit":  # already applied: record verdict in the audit log only
        edits = [e for e in p.get("edits") or [] if isinstance(e, dict)]
        evaluate_pre("Edit", {"file_path": str(p.get("file_path", "")), "edits": edits}, sid)
        return None
    return None  # stop / unknown events: nothing to say


def run(event: str) -> int:
    raw = ""
    try:
        raw, payload = read_stdin()
        emit(_handle(event, payload))
    except Exception as e:  # noqa: BLE001
        if event == "beforeShellExecution" and not audit_mode():
            emit({"permission": "ask", "user_message": error_reason(e), "agent_message": error_reason(e)})
        elif event in PERMISSION_EVENTS:
            emit({"permission": "allow"})  # fail-open (empty output would block in Cursor)
    return 0


def hooks_config(python: str = sys.executable) -> dict:
    h = lambda ev, **kw: [{"command": hook_command(AGENT, ev, python), "timeout": 15, **kw}]  # noqa: E731
    return {"version": 1, "hooks": {
        "beforeShellExecution": h("beforeShellExecution"),
        "beforeMCPExecution": h("beforeMCPExecution"),
        "beforeReadFile": h("beforeReadFile"),
        "preToolUse": h("preToolUse", matcher="Write|Delete"),
        "postToolUse": h("postToolUse", matcher="MCP:.*|Shell|Read|Grep|.*[Ww]eb.*"),
        "afterFileEdit": h("afterFileEdit"),
    }}


def install_preview() -> str:
    from . import launcher_note
    return ("// Merge into ~/.cursor/hooks.json (user) or <project>/.cursor/hooks.json — not written by AgentGuard. "
            + launcher_note(AGENT) + "\n" + json.dumps(hooks_config(), indent=2))


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:], run, install_preview, EVENTS))
