"""GitHub Copilot CLI / VS Code agent hooks adapter.

Docs (fetched 2026-12-01):
  https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-hooks-reference   confidence: high
  https://code.visualstudio.com/docs/agent-customization/hooks  (VS Code, Preview; shares the Copilot
  runtime; PascalCase events use the Claude-compatible snake_case payload)               confidence: medium

Config: ``.github/hooks/*.json`` (repo), or a ``hooks`` block in ``~/.copilot/settings.json`` (user):
    {"version": 1, "hooks": {"preToolUse": [{"type": "command", "bash": "...", "powershell": "...",
                                             "timeoutSec": 15}]}}
Two payload styles, both handled:
  camelCase  preToolUse : {sessionId, timestamp, cwd, toolName, toolArgs}
  PascalCase PreToolUse : {session_id, hook_event_name, cwd, tool_name (Claude names), tool_input}
  postToolUse adds toolResult {resultType, textResultForLlm} / tool_result {text_result_for_llm}.
preToolUse stdout: {"permissionDecision": "allow|deny|ask", "permissionDecisionReason": ...}; "ask"
is honoured interactively (denied in cloud agent / autopilot). We also include Claude-style
``hookSpecificOutput`` in the same single object for VS Code's PascalCase format.
Exit codes: our process always exits 0 (Copilot treats other non-zero exits as fail-closed deny).

UNVERIFIED: per-tool argument names are not documented. Assumed: bash/powershell {command},
view {path}, edit {path, old_str, new_str}, create {path, file_text}, web_fetch {url}.
postToolUse output fields are not documented -> post event only records taint / logs, prints nothing.
MCP tool naming is not documented; names already in ``mcp__server__tool`` form are passed through.
"""
from __future__ import annotations

import json
import sys

from . import (Decision, audit_mode, emit, error_reason, evaluate_post, evaluate_pre, hook_command,
               main as _main, parse_json_maybe, raw_mentions_shell, raw_of, read_stdin)

AGENT = "copilot"
EVENTS = ("preToolUse", "postToolUse", "PreToolUse", "PostToolUse")
_NAME = {"bash": "Bash", "powershell": "PowerShell", "view": "Read", "edit": "Edit", "str_replace_editor": "Edit",
         "create": "Write", "glob": "Glob", "grep": "Grep", "rg": "Grep", "web_fetch": "WebFetch",
         "web_search": "WebSearch", "task": "Task"}


def map_tool(name: str, args) -> tuple[str, dict]:
    ti = parse_json_maybe(args)
    tool = _NAME.get(name, name)
    out = dict(ti)
    if "path" in ti and "file_path" not in ti and tool in ("Read", "Edit", "Write"):
        out["file_path"] = ti["path"]
    if tool == "Edit" and "new_str" in ti:
        out["new_string"] = ti["new_str"]
    if tool == "Write" and "file_text" in ti:
        out["content"] = ti["file_text"]
    return tool, out


def _fields(p: dict) -> tuple[str, dict, str | None]:
    name = str(p.get("toolName") or p.get("tool_name") or "")
    args = p.get("toolArgs") if "toolArgs" in p else p.get("tool_input")
    return (*map_tool(name, args), p.get("sessionId") or p.get("session_id"))


def _decision_out(d: Decision) -> dict:
    return {"permissionDecision": d.decision, "permissionDecisionReason": d.reason,
            "hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": d.decision,
                                   "permissionDecisionReason": d.reason}}


def _result_text(p: dict):
    r = p.get("toolResult") or p.get("tool_result") or p.get("tool_response")
    if isinstance(r, dict):
        return r.get("textResultForLlm") or r.get("text_result_for_llm") or r
    return r


def run(event: str) -> int:
    raw = ""
    pre = event.lower() == "pretooluse"
    try:
        raw, p = read_stdin()
        tool, ti, sid = _fields(p)
        if pre:
            d = evaluate_pre(tool, ti, sid)
            if d is not None:
                emit(_decision_out(d))
        else:
            evaluate_post(tool, ti, _result_text(p), sid)  # taint + log only (output schema undocumented)
    except Exception as e:  # noqa: BLE001
        if pre and raw_mentions_shell(raw_of(e, raw)) and not audit_mode():
            emit(_decision_out(Decision("ask", error_reason(e))))
    return 0


def hooks_file(python: str = sys.executable) -> dict:
    h = lambda ev: [{"type": "command", "command": hook_command(AGENT, ev, python), "timeoutSec": 15}]  # noqa: E731
    return {"version": 1, "hooks": {"preToolUse": h("preToolUse"),
                                    "postToolUse": [{**h("postToolUse")[0], "matcher": "web_fetch|web_search|mcp.*|bash|powershell|view"}]}}


def install_preview() -> str:
    from . import launcher_note
    return ("// Save as .github/hooks/agentguard.json (repo) or merge the \"hooks\" block into\n"
            "// ~/.copilot/settings.json — not written by AgentGuard\n"
            "// " + launcher_note(AGENT) + "\n" + json.dumps(hooks_file(), indent=2))


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:], run, install_preview, EVENTS))
