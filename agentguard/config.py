from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

HOME = Path(os.environ.get("AGENTGUARD_HOME", Path.home() / ".agentguard"))
CONFIG_PATH = HOME / "config.json"
EVENTS_PATH = HOME / "events.jsonl"
BASELINE_PATH = HOME / "baseline.json"

DEFAULT = {
    "llm": {
        "enabled": False,
        "url": "http://127.0.0.1:8765/v1/chat/completions",
        "model": "Qwen/Qwen3Guard-Gen-0.6B",
        "timeout": 4,
        "max_chars": 2000,
    },
    "notify": {"toast": True, "min_action": "WARN"},
    # 알려진 정상 행위 예외. rule=규칙ID 접두어, image/parent/cmd=부분일치
    "allowlist": [
        {"rule": "SIGMA:", "parent": "\\claude.exe", "cmd": "CLAUDE_CODE_SHELL_LAUNCHER_SCRIPT",
         "why": "Claude Code 자체 셸 런처(출력이 Temp로 리다이렉트됨)"},
        {"rule": "SIGMA:", "parent": "\\claude.exe", "cmd": "-EncodedCommand dAByAGEAcAB7AGUAeABpAHQAIAAxAH0A",
         "why": "Claude Code의 PowerShell 런처(trap{exit 1};… 를 인코딩해 전달). 안쪽 명령은 L1 해독 후 명령 규칙으로 계속 검사"},
        {"rule": "C007", "parent": "\\claude.exe", "cmd": "-EncodedCommand dAByAGEAcAB7AGUAeABpAHQAIAAxAH0A",
         "why": "같은 런처의 '인코딩 명령' 자체는 정상. 해독된 안쪽 명령의 위험 규칙은 그대로 적용"},
    ],
    "monitor": {"process_interval": 1.0, "config_interval": 2.0, "port_interval": 30.0},
}


def load_config() -> dict:
    cfg = json.loads(json.dumps(DEFAULT))
    try:
        user = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        for k, v in user.items():
            if isinstance(v, dict) and isinstance(cfg.get(k), dict):
                cfg[k].update(v)
            else:
                cfg[k] = v
    except (OSError, ValueError, AttributeError):
        pass
    return cfg


class ConfigLocked(PermissionError):
    """config.json이 잠겨 있다(harden --apply). 사람이 `agentguard harden --unlock` 으로 풀어야 한다."""


def save_config(cfg: dict) -> None:
    HOME.mkdir(parents=True, exist_ok=True)
    try:
        CONFIG_PATH.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
    except PermissionError as e:
        raise ConfigLocked(f"{CONFIG_PATH} 가 잠겨 있습니다. 사람이 터미널에서 `agentguard harden --unlock` 으로 푼 뒤 다시 하세요.") from e


def config_sha256() -> str:
    """config.json 내용의 해시(없으면 'absent', 읽을 수 없으면 'unreadable'). 세션 고정·변조 탐지용."""
    try:
        return hashlib.sha256(CONFIG_PATH.read_bytes()).hexdigest()
    except FileNotFoundError:
        return "absent"
    except OSError:
        return "unreadable"


# ---------------------------------------------------------------- 보안 상태(모드·오염 정책)와 하한
#
# 같은 사용자 권한의 에이전트는 config.json·환경변수를 바꿀 수 있다. 그래서 효과적인 값은
#   max(사용자 설정·환경변수, 시스템 정책 하한, 세션 고정값)
# 이다. 시스템 정책 파일은 별도 주체(root/Administrators)가 소유하도록 `agentguard harden --print-os-acl` 이 안내한다.

MODE_RANK = {"audit": 0, "enforce": 1}
TAINT_RANK = {"off": 0, "injection_only": 1, "strict": 2}

# 세션 고정값(hook이 PreToolUse/PostToolUse마다 다시 채운다). 이 값보다 약한 설정은 무시된다.
PIN_OVERRIDE: dict = {}


def system_policy_path() -> Path:
    v = os.environ.get("AGENTGUARD_SYSTEM_POLICY")
    if v:
        return Path(v)
    if os.name == "nt":
        return Path(os.environ.get("ProgramData") or r"C:\ProgramData") / "AgentGuard" / "policy.json"
    return Path("/etc/agentguard/policy.json")


def system_policy() -> dict:
    """별도 주체가 소유한 정책(하한). 없거나 심볼릭 링크거나 읽을 수 없으면 {}."""
    try:
        p = system_policy_path()
        if p.is_symlink():
            return {}
        d = json.loads(p.read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _strongest(rank: dict, *vals) -> str:
    vs = [v for v in vals if v in rank]
    return max(vs, key=rank.__getitem__)


# 환경변수는 에이전트 실행기(Claude Code 등)가 시작할 때 정해져 훅 프로세스로 그대로 넘어온다. 에이전트의 도구(셸)는
# 자식 프로세스라 세션 도중 이 값을 바꿀 수 없다 → 실행기의 선언으로 따르고(바뀌면 변조 의심으로 기록만),
# 에이전트가 쓸 수 있는 파일(config.json)에서 온 값만 세션 고정값 아래로 내려가지 못하게 한다.

def _config_hook(key: str, rank: dict, default: str) -> str:
    try:
        v = load_config().get("hook", {}).get(key, default)
    except Exception:  # noqa: BLE001  설정을 못 읽으면 기본(강한 쪽)
        v = default
    return v if v in rank else default


def env_mode() -> str | None:
    e = os.environ.get("AGENTGUARD_HOOK_MODE")
    return (e if e in MODE_RANK else "enforce") if e else None


def env_taint() -> str | None:
    e = os.environ.get("AGENTGUARD_TAINT")
    return (e if e in TAINT_RANK else "injection_only") if e else None


def requested_mode() -> str:
    """환경변수(실행기 선언) 또는 config.json(세션 고정값 아래로 내려가지 않음). 읽지 못하면 enforce."""
    return env_mode() or _strongest(MODE_RANK, _config_hook("mode", MODE_RANK, "enforce"), PIN_OVERRIDE.get("mode"))


def requested_taint() -> str:
    return env_taint() or _strongest(TAINT_RANK, _config_hook("taint", TAINT_RANK, "injection_only"), PIN_OVERRIDE.get("taint"))


def floor() -> dict:
    h = system_policy().get("hook") or {}
    return {"mode": h.get("mode") if h.get("mode") in MODE_RANK else "audit",
            "taint": h.get("taint") if h.get("taint") in TAINT_RANK else "off"}


def hook_mode() -> str:
    """효과적인 훅 모드: max(요청값, 시스템 하한). 요청값의 config 부분은 세션 고정값 아래로 내려가지 않는다."""
    return _strongest(MODE_RANK, requested_mode(), floor()["mode"])


def taint_policy() -> str:
    return _strongest(TAINT_RANK, requested_taint(), floor()["taint"])


def security_state() -> dict:
    """세션에 고정할 상태: 에이전트가 쓸 수 있는 파일(config.json)과 시스템 하한에서 온 값 + 환경변수 기록."""
    f = floor()
    return {"mode": _strongest(MODE_RANK, _config_hook("mode", MODE_RANK, "enforce"), f["mode"]),
            "taint": _strongest(TAINT_RANK, _config_hook("taint", TAINT_RANK, "injection_only"), f["taint"]),
            "config_sha256": config_sha256(), "env_mode": env_mode(), "env_taint": env_taint()}
