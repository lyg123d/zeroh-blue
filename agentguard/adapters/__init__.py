"""Pre-execution hook adapters for AI coding agents other than Claude Code.

Each adapter (cursor, gemini, codex, copilot) translates the agent's hook stdin JSON into
AgentGuard's Claude-style tool model (Bash / Read / Write / Edit / mcp__<server>__<tool> ...),
runs the *same* decision logic as ``agentguard.hook`` (engine + supply-chain check for install
commands + protected zones + session taint + audit mode) and prints the agent's own decision JSON.

Decision reuse: ``hook._pre`` / ``hook._post`` are called unchanged with their stdout captured,
so any change to hook.py's policy automatically applies to every adapter.

Shared conventions
  - AGENTGUARD_HOOK_MODE=audit (or config hook.mode=audit): log only, never block.
  - AGENTGUARD_ASK_FALLBACK=deny|allow (default deny): what to do with an "ask" (WARN / taint)
    verdict on agents whose hook API has no enforced "ask" (Codex PreToolUse, Gemini BeforeTool,
    Cursor preToolUse/beforeReadFile). "allow" lets the call through with a warning message.
  - Errors: fail-open, except shell tool events -> ask (mirrors hook.py).
  - Nothing here writes agent configs. ``install_preview(agent)`` only returns a snippet.

Usage:  python -m agentguard.adapters.<agent> <event>|preview
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import re
import sys
from typing import Callable, NamedTuple

AGENTS = ("cursor", "gemini", "codex", "copilot")
_RANK = {None: 0, "allow": 0, "ask": 1, "deny": 2}


class Decision(NamedTuple):
    decision: str  # "deny" | "ask"
    reason: str


class PostResult(NamedTuple):
    block: bool    # True = hook.py would have returned decision=block
    message: str   # warning for the agent (untrusted-content notice)


# ---------------------------------------------------------------- shared checks (reuse hook.py)

def evaluate_pre(tool: str, tool_input: dict | None, session_id: str | None = None) -> Decision | None:
    """Run hook.py's PreToolUse logic. None = allow (or audit mode)."""
    from .. import hook
    payload = {"tool_name": tool, "tool_input": tool_input or {}, "session_id": session_id}
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        hook._pre(payload)
    out = buf.getvalue().strip()
    if not out:
        return None
    h = json.loads(out).get("hookSpecificOutput", {})
    return Decision(h.get("permissionDecision", "ask"), h.get("permissionDecisionReason", "AgentGuard"))


def evaluate_post(tool: str, tool_input: dict | None, response, session_id: str | None = None) -> PostResult | None:
    """Run hook.py's PostToolUse logic (injection scan + session taint recording)."""
    from .. import hook
    payload = {"tool_name": tool, "tool_input": tool_input or {}, "tool_response": response, "session_id": session_id}
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        hook._post(payload)
    out = buf.getvalue().strip()
    if not out:
        return None
    o = json.loads(out)
    msg = o.get("reason") or o.get("hookSpecificOutput", {}).get("additionalContext", "")
    return PostResult(o.get("decision") == "block", msg)


def combine(decisions) -> Decision | None:
    worst = None
    for d in decisions:
        if d is not None and _RANK[d.decision] > _RANK[worst.decision if worst else None]:
            worst = d
    return worst


def audit_mode() -> bool:
    try:
        from ..hook import audit_mode as am
        return am()
    except Exception:  # noqa: BLE001
        return os.environ.get("AGENTGUARD_HOOK_MODE") == "audit"


def ask_fallback() -> str:
    v = os.environ.get("AGENTGUARD_ASK_FALLBACK", "deny").lower()
    return v if v in ("deny", "allow") else "deny"


def error_reason(e: BaseException) -> str:
    return f"AgentGuard 내부 오류로 판정 불가 — 직접 확인하세요 ({type(e).__name__})"


SHELL_HINT_RX = re.compile(r'"(tool_?[Nn]ame|toolName)"\s*:\s*"(Bash|PowerShell|bash|powershell|run_shell_command|Shell)"')


def raw_mentions_shell(raw: str) -> bool:
    """Best-effort: does an unparseable payload look like a shell tool call?"""
    return bool(SHELL_HINT_RX.search(raw or ""))


# ---------------------------------------------------------------- I/O helpers

class PayloadError(ValueError):
    def __init__(self, raw: str, msg: str):
        super().__init__(msg)
        self.raw = raw


def read_stdin() -> tuple[str, dict]:
    """Returns (raw, payload). On bad JSON raises PayloadError carrying the raw text."""
    raw = sys.stdin.buffer.read().decode("utf-8-sig", errors="replace")  # tolerate a BOM (Windows shells)
    try:
        payload = json.loads(raw or "{}")
    except ValueError as e:
        raise PayloadError(raw, str(e)) from e
    if not isinstance(payload, dict):
        raise PayloadError(raw, "payload is not a JSON object")
    return raw, payload


def raw_of(e: BaseException, raw: str) -> str:
    return getattr(e, "raw", None) or raw


def emit(obj: dict | None) -> None:
    if obj is None:
        return
    sys.stdout.write(json.dumps(obj, ensure_ascii=True))  # ASCII: safe on any console code page
    sys.stdout.flush()


def parse_json_maybe(v) -> dict:
    if isinstance(v, dict):
        return v
    if isinstance(v, str) and v.strip():
        try:
            o = json.loads(v)
            return o if isinstance(o, dict) else {"value": o}
        except ValueError:
            return {"raw": v}
    return {}


_PLAIN_RX = re.compile(r"[A-Za-z0-9_./:+@%=,-]+")


def _python_token(python: str, windows: bool | None = None) -> str:
    """셸 문자열 속 인터프리터 경로. 따옴표가 필요 없게 쓸 수 있으면(공백·특수문자 없음) 그대로 쓴다 —
    sh·cmd·PowerShell 모두 같은 뜻. Windows 경로는 / 로 바꾼다(PowerShell·cmd·Git Bash 공통).
    공백이 있으면 POSIX는 shlex 인용, Windows는 PowerShell 호출 연산자(& "...")를 쓴다
    ('"python" -m …' 형태는 PowerShell에서 문자열 식 뒤의 토큰으로 해석돼 실패한다: 12/3 사고)."""
    import shlex
    windows = (os.name == "nt") if windows is None else windows
    p = python.replace("\\", "/") if windows else python
    if _PLAIN_RX.fullmatch(p):
        return p
    if windows:
        return '& "' + p.replace('"', '') + '"'
    return shlex.quote(p)


def hook_command(agent: str, event: str, python: str = sys.executable, windows: bool | None = None) -> str:
    """셸을 거치는 에이전트용 명령(Python 3.10 이하 호환)."""
    return f"{_python_token(python, windows)} -m agentguard.adapters.{agent} {event}"


def launcher_argv(agent: str, event: str, python: str = sys.executable) -> list[str]:
    """셸 없이 실행할 수 있는 에이전트용(command + args): 파일 경로로 직접 실행하는 hook_main.py 런처."""
    from pathlib import Path
    return [python, str(Path(__file__).resolve().parent.parent / "hook_main.py"), "adapter", agent, event]


def launcher_note(agent: str, event: str = "<event>") -> str:
    return "Shell-free alternative (agents that accept argv): " + json.dumps(launcher_argv(agent, event))


def install_preview(agent: str) -> str:
    """Return the config snippet a user would add for ``agent``. Never writes anything."""
    if agent not in AGENTS:
        raise ValueError(f"unknown agent {agent!r}; choose from {', '.join(AGENTS)}")
    import importlib
    return importlib.import_module(f"{__name__}.{agent}").install_preview()


def main(argv: list[str], run: Callable[[str], int], preview: Callable[[], str], events: tuple[str, ...]) -> int:
    if not argv or argv[0] in ("-h", "--help"):
        print(f"usage: python -m <module> <event>|preview\n  events: {', '.join(events)}")
        return 0
    if argv[0] == "preview":
        sys.stdout.write(preview() + "\n")
        return 0
    return run(argv[0])
