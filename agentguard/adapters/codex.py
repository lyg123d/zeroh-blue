"""OpenAI Codex CLI hooks adapter.

Docs (fetched 2026-12-01): https://developers.openai.com/codex/hooks
  (308-redirects to https://learn.chatgpt.com/docs/hooks.md)                 confidence: high
Codex now ships Claude-style lifecycle hooks (on by default; ``[features] hooks = false`` disables),
so the older ``notify`` program (post-turn notification only, no blocking) is not needed.

Config: ``$CODEX_HOME/hooks.json`` (~/.codex/hooks.json), inline ``[hooks]`` in ~/.codex/config.toml,
or ``<repo>/.codex/`` (trusted projects only). New/changed hooks must be approved via ``/hooks``.
Stdin (tool events): session_id, turn_id, cwd, hook_event_name, model, tool_name, tool_use_id,
tool_input, tool_response (PostToolUse).
tool_name: ``Bash`` (shell + unified exec; tool_input.command), ``apply_patch`` (tool_input.command
holds the patch text), MCP ``mcp__<server>__<tool>``, other function tools by name.
Hosted tools (e.g. web search) do NOT trigger hooks.

PreToolUse output: {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
"permissionDecisionReason": ...}} (or exit 2). ``permissionDecision: "ask"`` is UNSUPPORTED (the hook run
is marked failed and the tool proceeds) -> AGENTGUARD_ASK_FALLBACK (default deny; "allow" emits a
systemMessage + additionalContext warning instead).
PostToolUse: {"decision": "block", "reason"} replaces the tool result with our feedback (cannot undo
the command), ``hookSpecificOutput.additionalContext`` adds context.
Limitation (per docs): hooks are a guardrail, not a complete enforcement boundary; errors/timeouts
fail open. A ``PermissionRequest`` event also exists but is not used here.
"""
from __future__ import annotations

import re
import sys

from . import (Decision, ask_fallback, audit_mode, combine, emit, error_reason, evaluate_post, evaluate_pre,
               hook_command, main as _main, parse_json_maybe, raw_mentions_shell, raw_of, read_stdin)

AGENT = "codex"
EVENTS = ("PreToolUse", "PostToolUse")
_PATCH_FILE_RX = re.compile(r"^\*\*\* (?:Add|Update|Delete) File: (.+?)\s*$|^\*\*\* Move to: (.+?)\s*$", re.M)


def patch_edits(patch: str) -> list[dict]:
    """apply_patch envelope -> one Edit tool_input per touched file (added lines as new_string)."""
    out, cur, added = [], None, []
    for line in patch.splitlines():
        m = _PATCH_FILE_RX.match(line)
        if m:
            if cur:
                out.append({"file_path": cur, "new_string": "\n".join(added)})
            cur, added = (m.group(1) or m.group(2)), []
        elif cur and line.startswith("+"):
            added.append(line[1:])
    if cur:
        out.append({"file_path": cur, "new_string": "\n".join(added)})
    return out


def _pre(tool: str, ti: dict, sid) -> Decision | None:
    if tool == "apply_patch":
        patch = str(ti.get("command") or ti.get("patch") or ti.get("input") or "")
        return combine(evaluate_pre("Edit", e, sid) for e in patch_edits(patch))
    if tool in ("Bash", "shell", "exec_command", "local_shell"):
        cmd = ti.get("command") or ti.get("cmd") or ""
        cmd = " ".join(map(str, cmd)) if isinstance(cmd, list) else str(cmd)
        return evaluate_pre("Bash", {"command": cmd}, sid)
    return evaluate_pre(tool, ti, sid)


def _pre_output(d: Decision | None) -> dict | None:
    if d is None:
        return None
    if d.decision == "deny" or ask_fallback() == "deny":
        return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                       "permissionDecisionReason": d.reason}}
    return {"systemMessage": f"[AgentGuard warning] {d.reason}",
            "hookSpecificOutput": {"hookEventName": "PreToolUse", "additionalContext": d.reason}}


def run(event: str) -> int:
    raw = ""
    try:
        raw, p = read_stdin()
        tool, ti, sid = str(p.get("tool_name", "")), parse_json_maybe(p.get("tool_input")), p.get("session_id")
        if event == "PreToolUse":
            emit(_pre_output(_pre(tool, ti, sid)))
        elif event == "PostToolUse":
            if tool == "apply_patch":
                return 0
            r = evaluate_post(tool, ti, p.get("tool_response"), sid)
            if r and not audit_mode():
                out = {"hookSpecificOutput": {"hookEventName": "PostToolUse", "additionalContext": r.message}}
                if r.block:
                    out.update(decision="block", reason=r.message)
                emit(out)
    except Exception as e:  # noqa: BLE001
        if event == "PreToolUse" and raw_mentions_shell(raw_of(e, raw)) and not audit_mode():
            emit(_pre_output(Decision("ask", error_reason(e))))
    return 0


def toml_snippet(python: str = sys.executable) -> str:
    import json

    def block(ev: str, matcher: str) -> str:
        cmd = json.dumps(hook_command(AGENT, ev, python))  # TOML 기본 문자열(이스케이프 포함) — 따옴표를 지우지 않는다
        return (f"[[hooks.{ev}]]\nmatcher = '{matcher}'\n\n[[hooks.{ev}.hooks]]\ntype = \"command\"\n"
                f"command = {cmd}\ntimeout = 15\nstatusMessage = \"AgentGuard check\"\n")
    return block("PreToolUse", "*") + "\n" + block("PostToolUse", "^(Bash|mcp__.*)$")


def install_preview() -> str:
    from . import launcher_note
    return ("# Add to ~/.codex/config.toml (or the same structure in ~/.codex/hooks.json);\n"
            "# then approve it with /hooks in Codex. Not written by AgentGuard.\n"
            f"# {launcher_note(AGENT)}\n" + toml_snippet())


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:], run, install_preview, EVENTS))
