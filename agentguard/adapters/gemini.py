"""Gemini CLI hooks adapter.

Docs (fetched 2026-12-01):
  https://geminicli.com/docs/hooks/reference/    (events, stdin/stdout schema)   confidence: high
  https://geminicli.com/docs/reference/tools/    (built-in tool names/args)       confidence: medium-high
  (The hooks page notes Gemini CLI was superseded by "Antigravity CLI" for unpaid/Google One tiers on
   2026-06-18; Antigravity's hook API was not verified and is NOT covered here.)

Config: ``~/.gemini/settings.json`` or ``<project>/.gemini/settings.json``:
    {"hooks": {"BeforeTool": [{"matcher": "<regex>", "hooks": [{"type": "command", "command": "...",
                                                                "timeout": 15000}]}]}}   (timeout in ms)
Stdin base: session_id, transcript_path, cwd, hook_event_name, timestamp.
  BeforeTool: tool_name, tool_input, mcp_context?, original_request_name
  AfterTool : + tool_response {llmContent, returnDisplay, error?}
Stdout: {"decision": "allow"|"deny" ("block" alias), "reason", "systemMessage",
         "hookSpecificOutput": {"additionalContext": ...}}. Exit 2 = block (stderr = reason).
There is NO documented "ask" decision -> AGENTGUARD_ASK_FALLBACK (default deny). Gemini's own
confirmation prompt still applies to calls we let through. For a clean call we print nothing (we do
not print decision=allow, because it is unclear whether that would skip Gemini's own confirmation).

Tool mapping: run_shell_command->Bash, read_file/read_many_files->Read, write_file->Write,
replace->Edit, glob->Glob, grep_search|search_file_content->Grep, list_directory->LS,
web_fetch->WebFetch (URL extracted from ``prompt``), google_web_search->WebSearch,
MCP ``mcp_<server>_<tool>`` -> mcp__<server>__<tool> (server from mcp_context when present;
mcp_context field names are UNVERIFIED, we try server_name/serverName/server).
"""
from __future__ import annotations

import json
import re
import sys

from . import (Decision, ask_fallback, audit_mode, emit, error_reason, evaluate_post, evaluate_pre,
               hook_command, main as _main, parse_json_maybe, raw_mentions_shell, raw_of, read_stdin)

AGENT = "gemini"
EVENTS = ("BeforeTool", "AfterTool")
_URL_RX = re.compile(r"https?://[^\s\"'<>]+")


def _mcp_name(name: str, ctx) -> str:
    ctx = ctx if isinstance(ctx, dict) else {}
    server = next((str(ctx[k]) for k in ("server_name", "serverName", "server") if ctx.get(k)), "")
    tool = next((str(ctx[k]) for k in ("tool_name", "toolName", "tool") if ctx.get(k)), "")
    rest = name[4:] if name.startswith("mcp_") else name
    if server and not tool:
        tool = rest[len(server) + 1:] if rest.startswith(server + "_") else rest
    if not server:  # ambiguous split: keep whole remainder as tool name
        server, tool = "unknown", rest
    return f"mcp__{server}__{tool}"


def map_tool(name: str, ti, mcp_context=None) -> tuple[str, dict]:
    ti = parse_json_maybe(ti)
    if name == "run_shell_command":
        return "Bash", {"command": str(ti.get("command", ""))}
    if name in ("read_file", "read_many_files"):
        return "Read", {"file_path": str(ti.get("file_path") or ti.get("absolute_path") or ti.get("path") or "")}
    if name == "write_file":
        return "Write", {"file_path": str(ti.get("file_path", "")), "content": str(ti.get("content", ""))}
    if name == "replace":
        return "Edit", {"file_path": str(ti.get("file_path", "")), "old_string": str(ti.get("old_string", "")),
                        "new_string": str(ti.get("new_string", ""))}
    if name == "glob":
        return "Glob", {"pattern": str(ti.get("pattern", "")), "path": str(ti.get("dir_path", ""))}
    if name in ("grep_search", "search_file_content"):
        return "Grep", {"pattern": str(ti.get("pattern", "")), "path": str(ti.get("dir_path", ""))}
    if name == "list_directory":
        return "LS", {"path": str(ti.get("dir_path", ""))}
    if name == "web_fetch":
        m = _URL_RX.search(str(ti.get("prompt", "")) + " " + str(ti.get("url", "")))
        return "WebFetch", ({"url": m.group(0)} if m else {}) | {"prompt": str(ti.get("prompt", ""))}
    if name == "google_web_search":
        return "WebSearch", {"query": str(ti.get("query", ""))}
    if name.startswith("mcp_") or mcp_context:
        return _mcp_name(name, mcp_context), ti
    return name, ti


def _response_text(resp) -> str:
    if isinstance(resp, dict):
        c = resp.get("llmContent", resp.get("returnDisplay"))
        if isinstance(c, str):
            return c
        if isinstance(c, list):
            return "\n".join(p.get("text", "") if isinstance(p, dict) else str(p) for p in c)
        if c is not None:
            return json.dumps(c, ensure_ascii=False)
    return resp if isinstance(resp, str) else json.dumps(resp, ensure_ascii=False)


def _deny(reason: str) -> dict:
    return {"decision": "deny", "reason": reason, "systemMessage": reason}


def _before(d: Decision | None) -> dict | None:
    if d is None:
        return None
    if d.decision == "deny" or ask_fallback() == "deny":
        return _deny(d.reason)
    return {"systemMessage": f"[AgentGuard warning] {d.reason}"}


def run(event: str) -> int:
    raw = ""
    try:
        raw, p = read_stdin()
        tool, ti = map_tool(str(p.get("tool_name", "")), p.get("tool_input"), p.get("mcp_context"))
        sid = p.get("session_id")
        if event == "BeforeTool":
            emit(_before(evaluate_pre(tool, ti, sid)))
        elif event == "AfterTool":
            r = evaluate_post(tool, ti, _response_text(p.get("tool_response")), sid)
            if r and not audit_mode():
                out = {"hookSpecificOutput": {"hookEventName": "AfterTool", "additionalContext": r.message}}
                if r.block:
                    out.update(decision="deny", reason=r.message)
                emit(out)
    except Exception as e:  # noqa: BLE001
        if event == "BeforeTool" and raw_mentions_shell(raw_of(e, raw)) and not audit_mode():
            emit(_before(Decision("ask", error_reason(e))))
    return 0


def settings_snippet(python: str = sys.executable) -> dict:
    h = lambda ev, name: [{"type": "command", "name": name, "command": hook_command(AGENT, ev, python),  # noqa: E731
                           "timeout": 15000}]
    return {"hooks": {
        "BeforeTool": [{"matcher": ".*", "hooks": h("BeforeTool", "agentguard-pre")}],
        "AfterTool": [{"matcher": "web_fetch|google_web_search|read_file|run_shell_command|mcp_.*",
                       "hooks": h("AfterTool", "agentguard-post")}],
    }}


def install_preview() -> str:
    from . import launcher_note
    return ("// Merge into ~/.gemini/settings.json or <project>/.gemini/settings.json — not written by AgentGuard. "
            + launcher_note(AGENT) + "\n" + json.dumps(settings_snippet(), indent=2))


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:], run, install_preview, EVENTS))
