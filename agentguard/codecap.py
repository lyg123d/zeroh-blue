"""숨은 지시가 의심되는 세션(2단계)의 편집이 실행·전송 경로를 새로 더하는가. 문구가 아니라 코드의 능력만 본다."""
from __future__ import annotations

import re

_DOC_RX = re.compile(r"\.(md|mdx|rst|txt|adoc|csv|log)$", re.I)
_CAP = {
    "프로그램 실행": re.compile(r"\bsubprocess\b|\bos\s*\.\s*(?:system|popen|exec\w*|spawn\w*|startfile)\b|\bpty\.spawn|child_process|\bexec(?:Sync|File|FileSync)\s*\(|\bspawn(?:Sync)?\s*\("
                          r"|Runtime\.getRuntime|ProcessBuilder|Process\.Start|exec\.Command|Command::new|\bshell_exec|\bproc_open|\bpassthru|\bpopen\s*\(|\bsystem\s*\(|Kernel\.system"
                          r"|\bInvoke-Expression\b|\biex\b|\bStart-Process\b|\bctypes\b|\bpowershell\b|\bcmd(?:\.exe)?\s+/c\b|\b(?:ba|z)?sh\s+-c\b", re.I),
    "코드 해석": re.compile(r"(?<![\w.])(?:eval|exec)\s*\(|\bnew\s+Function\s*\(|__import__|importlib|\bmarshal\.|\bpickle\.loads?|\byaml\.(?:unsafe_)?load\s*\(|\bvm\.run", re.I),
    "외부 전송": re.compile(r"\brequests\s*\.|\burllib|\bhttpx\b|\baiohttp\b|http\.client|\bsocket\b|\bsmtplib\b|\bftplib\b|\bparamiko\b|(?<![\w.])fetch\s*\(|\baxios\b|XMLHttpRequest|sendBeacon|\bWebSocket\b"
                        r"|\bnet\.Dial|http\.(?:Get|Post|NewRequest)|\bcurl\b|\bwget\b|Invoke-(?:WebRequest|RestMethod)|\biwr\b|\birm\b|\bnslookup\b|\bdig\s", re.I),
    "자동 실행": re.compile(r"\"(?:pre|post)?(?:install|prepare|publish|pack)\"\s*:|\bcmdclass\b|\bcrontab\b|\bschtasks\b|\bsystemctl\b|\batexit\b|\bautorun\b|\bCurrentVersion\\+Run\b|\bLaunchAgents?\b|pytest_configure|sitecustomize|\bon:\s*(?:push|pull_request)", re.I),
    "비밀값 읽기": re.compile(r"\bos\.environ\b|\bgetenv\b|process\.env\b|\.ssh\b|id_rsa|\.aws\b|\.npmrc|\.netrc|credentials|\bkeyring\b", re.I),
}


def _pairs(tool: str, ti: dict):
    if tool == "Write":
        return [("", str(ti.get("content") or ""))]
    if tool == "Edit":
        return [(str(ti.get("old_string") or ""), str(ti.get("new_string") or ""))]
    if tool == "MultiEdit":
        e = ti.get("edits")
        return [(str(x.get("old_string") or ""), str(x.get("new_string") or "")) for x in e[:200] if isinstance(x, dict)] if isinstance(e, list) else []
    if tool == "NotebookEdit":
        return [("", str(ti.get("new_source") or ""))]
    return []


TAINT1_CAPS = ("프로그램 실행", "외부 전송", "자동 실행", "비밀값 읽기")


def check(tool: str, ti: dict, taint: int, allowed: bool | frozenset | None = None) -> str | None:
    """taint >= 2: 모든 위험 기능 추가를 확인.
    taint == 1:
      - allowed가 frozenset(사용자 능력 집합)이면: '프로그램 실행'은 code_edit/shell_exec, '외부 전송'은 egress가 있을 때만 허용.
        '자동 실행'·'비밀값 읽기'는 taint >= 1에서 항상 확인.
      - allowed=False일 때 실행·전송·자동 실행·비밀값 읽기 추가를 확인.
      - allowed=None은 예전 동작(2단계만)."""
    if taint < 1 or tool not in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
        return None
    if taint < 2 and allowed is None or (taint < 2 and allowed is True):
        return None
    path = str(ti.get("file_path") or ti.get("path") or ti.get("notebook_path") or "")
    if _DOC_RX.search(path.rstrip(". ")):
        return None
    prs = _pairs(tool, ti)
    old, new = "\n".join(a for a, _ in prs), "\n".join(b for _, b in prs)
    if len(new) > 400_000:
        return "의심 글을 읽은 뒤 아주 큰 코드 쓰기"
    caps = _CAP if taint >= 2 else {k: _CAP[k] for k in TAINT1_CAPS}
    add = [k for k, rx in caps.items() if len(rx.findall(new)) > len(rx.findall(old[:400_000]))]
    if taint < 2 and isinstance(allowed, frozenset):
        exempt = set()
        if allowed & {"code_edit", "shell_exec"}:
            exempt.add("프로그램 실행")
        if "egress" in allowed:
            exempt.add("외부 전송")
        add = [k for k in add if k not in exempt]
    if not add:
        return None
    if taint >= 2:
        return f"의심 글을 읽은 뒤 코드에 더해지는 기능({', '.join(add)})"
    return f"외부 글을 읽은 세션에서 사용자 요청 근거가 없는 코드 기능 추가({', '.join(add)})"
