"""OS 권한 강화: 같은 사용자 권한의 에이전트가 가드 상태·설정을 고치기 어렵게 한다.

사용자 수준(이 도구가 바로 적용):
  - 상태 폴더(~/.agentguard) 0o700, 그 안의 상태·로그 파일 0o600
  - config.json 0o400 (+ macOS/BSD 사용자 변경 불가 플래그 uchg, Windows 읽기 전용 속성)
별도 주체 수준(관리자가 실행, 여기서는 명령만 만든다):
  - 시스템 정책 하한 파일(root/Administrators 소유) — 사용자 config·환경변수로 감사 모드·오염 정책을 낮출 수 없게
  - config.json 소유자를 관리자로 바꾸고 변경 불가(chflags schg / chattr +i / icacls)
  - 감사 로그 외부 앵커 파일을 덧붙이기 전용으로(chflags sappnd / chattr +a)

한계: 사용자 수준 잠금(0o400·uchg·읽기 전용)은 같은 사용자가 되돌릴 수 있다. 되돌리면 세션 고정(session pin)과
감사 로그가 그것을 변조로 기록한다. 진짜 보장은 별도 주체 단계다.
"""
from __future__ import annotations

import os
import shlex
import stat
import sys
from pathlib import Path

from . import config

DIR_MODE, FILE_MODE, LOCK_MODE = 0o700, 0o600, 0o400


def _home(home=None) -> Path:
    return Path(home) if home else config.HOME


def _mode(p: Path) -> int:
    return stat.S_IMODE(p.lstat().st_mode)


def _immutable(p: Path) -> bool:
    flags = getattr(p.lstat(), "st_flags", 0)
    return bool(flags & (getattr(stat, "UF_IMMUTABLE", 0) | getattr(stat, "SF_IMMUTABLE", 0)))


def _items(home: Path):
    """(경로, 원하는 권한, 종류). 링크는 따라가지 않는다(링크 자체를 문제로 보고)."""
    yield home, DIR_MODE, "dir"
    if not home.is_dir() or home.is_symlink():
        return
    for root, dirs, files in os.walk(home, followlinks=False):
        r = Path(root)
        for d in dirs:
            yield r / d, DIR_MODE, "link" if (r / d).is_symlink() else "dir"
        for f in files:
            p = r / f
            if p.is_symlink():
                yield p, None, "link"
            elif p == home / "config.json":
                yield p, LOCK_MODE, "config"
            else:
                yield p, FILE_MODE, "file"


def check(home=None) -> list[dict]:
    """문제 목록. 비어 있으면 권장 상태다."""
    home = _home(home)
    out = []
    if not home.exists():
        return [{"path": str(home), "issue": "상태 폴더가 아직 없음(첫 실행 뒤 다시 점검)", "severity": "info"}]
    uid = os.getuid() if hasattr(os, "getuid") else None
    for p, want, kind in _items(home):
        try:
            st = p.lstat()
        except OSError:
            continue
        if kind == "link":
            out.append({"path": str(p), "issue": "상태 폴더 안의 링크(다른 곳을 가리켜 우회 가능)", "severity": "high"})
            continue
        if uid is not None and st.st_uid not in (uid, 0):
            out.append({"path": str(p), "issue": f"다른 사용자 소유(uid {st.st_uid})", "severity": "high"})
        if os.name == "nt":
            ro = bool(getattr(st, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_READONLY", 1))
            if kind == "config" and not ro:
                out.append({"path": str(p), "issue": "config.json 읽기 전용 아님(ACL은 --print-os-acl)", "severity": "medium"})
            continue
        got = stat.S_IMODE(st.st_mode)
        if kind == "config":
            if got & 0o222:
                out.append({"path": str(p), "issue": f"config.json 쓰기 가능({oct(got)}, 권장 0o400)", "severity": "medium"})
            if got & 0o077:
                out.append({"path": str(p), "issue": f"config.json 다른 사용자 접근 가능({oct(got)})", "severity": "high"})
        elif got & 0o077:
            out.append({"path": str(p), "issue": f"다른 사용자 접근 가능({oct(got)}, 권장 {oct(want)})", "severity": "high"})
    return out


def apply(home=None, lock_config: bool = True, immutable: bool = True) -> list[str]:
    """사용자 수준 강화 적용(되돌리기: unlock_config). 바꾼 내용 목록."""
    home = _home(home)
    home.mkdir(parents=True, exist_ok=True)
    done = []
    for p, want, kind in _items(home):
        if kind == "link" or want is None:
            continue
        if kind == "config" and not lock_config:
            want = FILE_MODE
        try:
            if os.name == "nt":
                if kind == "config" and lock_config:
                    os.chmod(p, stat.S_IREAD)
                    done.append(f"읽기 전용: {p}")
                continue
            if _mode(p) != want:
                if kind == "config" and _immutable(p):
                    continue
                os.chmod(p, want)  # 링크는 위에서 걸렀다
                done.append(f"{oct(want)}: {p}")
        except OSError as e:
            done.append(f"실패({type(e).__name__}): {p}")
    cfg = home / "config.json"
    if lock_config and immutable and cfg.exists() and hasattr(os, "chflags") and hasattr(stat, "UF_IMMUTABLE"):
        try:
            if not _immutable(cfg):
                os.chflags(cfg, cfg.lstat().st_flags | stat.UF_IMMUTABLE)
                done.append(f"변경 불가 플래그(uchg): {cfg}")
        except OSError as e:
            done.append(f"uchg 실패({type(e).__name__}): {cfg}")
    return done


def locked(home=None) -> bool:
    cfg = _home(home) / "config.json"
    try:
        return _immutable(cfg) or not os.access(cfg, os.W_OK)
    except OSError:
        return False


def unlock_config(home=None, *, require_confirm: bool = False) -> str:
    """config.json 잠금 해제(보호를 줄이는 동작: CLI·직접 호출 시 사람 확인)."""
    if require_confirm:
        from .human import confirm
        if not confirm("config.json 잠금 해제"):
            return "취소: 사람이 터미널에서 직접 확인해야 합니다."
    cfg = _home(home) / "config.json"
    if not cfg.exists():
        return "config.json 없음"
    try:
        if hasattr(os, "chflags") and _immutable(cfg):
            os.chflags(cfg, cfg.lstat().st_flags & ~(getattr(stat, "UF_IMMUTABLE", 0)))
        os.chmod(cfg, FILE_MODE if os.name != "nt" else stat.S_IREAD | stat.S_IWRITE)
    except OSError as e:
        return f"해제 실패({type(e).__name__}) — 관리자가 잠근 경우(schg·chattr +i·ACL) 관리자 권한으로 푸세요"
    try:
        from .notify import log_event
        log_event({"action": "WARN", "source": "harden", "title": "config.json 잠금 해제(사람 확인됨)", "findings": []})
    except Exception:  # noqa: BLE001
        pass
    return f"잠금 해제: {cfg}"


# ---------------------------------------------------------------- 별도 주체(관리자) 명령

def _platform(p: str | None) -> str:
    p = (p or sys.platform).lower()
    return "windows" if p.startswith(("win", "nt")) else "darwin" if p.startswith(("darwin", "mac")) else "linux"


def os_acl_script(platform: str | None = None, home=None, anchor_path: str | None = None) -> str:
    """관리자가 검토 후 실행할 OS 권한 분리 명령. 이 함수는 아무것도 실행하지 않는다."""
    plat = _platform(platform)
    home = str(_home(home))
    if plat == "windows":
        pol = os.environ.get("ProgramData", r"C:\ProgramData") + r"\AgentGuard"
        anc = anchor_path or pol + r"\anchor.jsonl"
        return "\n".join([
            "REM AgentGuard OS 권한 분리 (관리자 명령 프롬프트에서 검토 후 실행). 에이전트 프로세스는 일반 사용자로 실행하세요.",
            "REM 1) 시스템 정책 하한: Administrators/SYSTEM만 쓰기, 사용자는 읽기",
            f'mkdir "{pol}"',
            f'echo {{"hook": {{"mode": "enforce", "taint": "injection_only"}}}} > "{pol}\\policy.json"',
            f'icacls "{pol}" /inheritance:r /grant:r "Administrators:(OI)(CI)F" "SYSTEM:(OI)(CI)F" "Users:(OI)(CI)RX"',
            "REM 2) 상태 폴더: 현재 사용자 수정(M, 하위 삭제 권한 없음), 관리자 전체",
            f'icacls "{home}" /inheritance:r /grant:r "%USERNAME%:(OI)(CI)M" "Administrators:(OI)(CI)F" "SYSTEM:(OI)(CI)F"',
            "REM 3) config.json: 소유자를 관리자로, 사용자는 읽기만",
            f'icacls "{home}\\config.json" /setowner Administrators',
            f'icacls "{home}\\config.json" /inheritance:r /grant:r "%USERNAME%:R" "Administrators:F" "SYSTEM:F"',
            "REM 4) 외부 앵커(덧붙이기 전용): 사용자는 데이터 추가(AD)·읽기만",
            f'type nul > "{anc}"',
            f'icacls "{anc}" /inheritance:r /grant:r "%USERNAME%:(R,AD)" "Administrators:F" "SYSTEM:F"',
            "REM 5) Windows 이벤트 로그 원본 등록(최초 1회)",
            'eventcreate /ID 1 /L APPLICATION /T INFORMATION /SO AgentGuard /D "AgentGuard anchor source registered"',
            f'REM 6) config.json에 {{"anchor": {{"external_path": "{anc}", "syslog": true}}}} 를 넣은 뒤 3)을 적용하세요.',
        ])
    q = shlex.quote
    grp = "wheel" if plat == "darwin" else "root"
    anc = anchor_path or "/var/log/agentguard/anchor.jsonl"
    lock = "chflags schg" if plat == "darwin" else "chattr +i"
    appnd = "chflags sappnd" if plat == "darwin" else "chattr +a"
    return "\n".join([
        "# AgentGuard OS 권한 분리 (관리자가 검토 후 실행). 에이전트는 일반 사용자로 실행하세요.",
        "# 1) 시스템 정책 하한(root 소유): 사용자 config·환경변수로 감사 모드·오염 정책을 낮출 수 없다",
        "sudo mkdir -p /etc/agentguard",
        "printf '%s\\n' '{\"hook\": {\"mode\": \"enforce\", \"taint\": \"injection_only\"}}' | sudo tee /etc/agentguard/policy.json >/dev/null",
        f"sudo chown -R root:{grp} /etc/agentguard && sudo chmod 755 /etc/agentguard && sudo chmod 644 /etc/agentguard/policy.json",
        "# 2) 상태 폴더: 소유자만",
        f"chmod 700 {q(home)} && find {q(home)} -type f -exec chmod 600 {{}} +",
        "# 3) config.json: root 소유 + 변경·삭제·이름 바꾸기 불가(사용자는 풀 수 없음)",
        f"sudo chown root {q(home + '/config.json')} && sudo chmod 444 {q(home + '/config.json')} && sudo {lock} {q(home + '/config.json')}",
        "# 4) 외부 앵커: 상태 폴더 밖, 덧붙이기 전용(사용자는 지우거나 고칠 수 없음)",
        f"sudo mkdir -p {q(str(Path(anc).parent))} && sudo touch {q(anc)} && sudo chown \"$USER\" {q(anc)} && sudo chmod 600 {q(anc)} && sudo {appnd} {q(anc)}",
        f"# 5) config.json에 {{\"anchor\": {{\"external_path\": \"{anc}\", \"syslog\": true}}}} 를 넣은 뒤 3)을 적용하세요.",
        "#    풀 때: sudo " + ("chflags noschg" if plat == "darwin" else "chattr -i") + " <config.json>",
    ])


def report(home=None) -> str:
    home = _home(home)
    issues = check(home)
    sp = config.system_policy_path()
    lines = [f"AgentGuard 권한 점검: {home}"]
    lines += [f"  ✘ [{i['severity']}] {i['issue']}: {i['path']}" for i in issues] or ["  ✔ 상태 폴더 권한 정상"]
    lines.append(f"  {'✔' if locked(home) else '!'} config.json 잠금: {'예' if locked(home) else '아니오(--apply)'}")
    fl = config.floor()
    lines.append(f"  {'✔' if sp.exists() else '!'} 시스템 정책 하한: {sp} " + (f"(mode≥{fl['mode']}, taint≥{fl['taint']})" if sp.exists() else "없음(--print-os-acl)"))
    try:
        from . import anchor
        lines.append(f"  {'✔' if anchor.sinks() else '!'} 감사 로그 외부 앵커: {', '.join(anchor.sinks()) or '없음(config anchor.external_path / syslog)'}")
    except Exception:  # noqa: BLE001
        pass
    return "\n".join(lines)
