"""경보 출력: 콘솔 + events.jsonl(비밀정보 마스킹, 10MB 회전) + (선택) Windows 토스트(소스별 30초 제한)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time

from .config import EVENTS_PATH, HOME, load_config

COLORS = {"BLOCK": "\033[41;97m", "WARN": "\033[43;30m", "ALLOW": "\033[42;30m", "INFO": "\033[44;97m"}
SEV_COLORS = {"critical": "\033[91m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[36m", "info": "\033[90m"}
RESET = "\033[0m"
LABEL = {"BLOCK": " 차단 ", "WARN": " 경고 ", "ALLOW": " 허용 ", "INFO": " 정보 "}
LOG_MAX = 10 * 1024 * 1024
TOAST_GAP = 30.0

_lock = threading.Lock()
_last_toast: dict[str, float] = {}


def _enable_ansi() -> None:
    """콘솔일 때만 ANSI 색상 활성화(cmd.exe를 띄우지 않음)."""
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass
    if os.name != "nt" or sys.stdout is None or not sys.stdout.isatty():
        return  # pythonw(콘솔 없음)에서는 stdout이 None
    try:
        import ctypes
        k = ctypes.windll.kernel32
        h = k.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if k.GetConsoleMode(h, ctypes.byref(mode)):
            k.SetConsoleMode(h, mode.value | 0x0004)
    except (AttributeError, OSError):
        pass


_enable_ansi()

_TOAST_PS = r"""
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] > $null
$t = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)
$x = $t.GetElementsByTagName('text')
$x.Item(0).AppendChild($t.CreateTextNode($env:AG_TITLE)) > $null
$x.Item(1).AppendChild($t.CreateTextNode($env:AG_BODY)) > $null
$id = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($id).Show([Windows.UI.Notifications.ToastNotification]::new($t))
"""


def toast(title: str, body: str, key: str = "") -> None:
    if os.name != "nt" or os.environ.get("AGENTGUARD_NO_TOAST"):
        return
    now = time.time()
    with _lock:
        if now - _last_toast.get(key, 0) < TOAST_GAP:
            return
        _last_toast[key] = now
    # 제목·본문은 환경변수로만 전달(스크립트 문자열에 끼워 넣지 않음 → 인젝션 불가)
    env = {**os.environ, "AG_TITLE": title[:120], "AG_BODY": body[:240]}
    try:
        subprocess.Popen(["powershell", "-NoProfile", "-NonInteractive", "-Command", _TOAST_PS], env=env,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except OSError:
        pass


def _redact_obj(o):
    from .engine import redact
    if isinstance(o, str):
        return redact(o)
    if isinstance(o, dict):
        return {k: _redact_obj(v) for k, v in o.items()}
    if isinstance(o, list):
        return [_redact_obj(v) for v in o]
    return o


GENESIS = "0" * 64


def _event_hash(prev: str, event: dict) -> str:
    import hashlib
    body = json.dumps({k: v for k, v in event.items() if k not in ("hash",)}, ensure_ascii=False, sort_keys=True)
    return hashlib.sha256((prev + body).encode("utf-8")).hexdigest()


def _last_hash(path) -> str:
    """파일 마지막 줄의 hash(없으면 GENESIS). 끝에서부터 최대 64KB만 읽는다."""
    try:
        with open(path, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - 65536))
            tail = f.read().decode("utf-8", errors="replace").strip().splitlines()
        for ln in reversed(tail):
            try:
                return json.loads(ln).get("hash") or GENESIS
            except ValueError:
                continue
    except OSError:
        pass
    return GENESIS


LOCK_TRIES = 500  # 0.01초씩(판정 중에는 훅이 줄인다)


class _FileLock:
    """여러 프로세스(감시·훅·웹)가 같은 로그에 쓰므로 체인이 갈라지지 않게 OS 잠금을 건다."""

    def __init__(self, path, strict=False):
        self.path, self.strict = path, strict

    def __enter__(self):
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_APPEND | getattr(os, "O_BINARY", 0), 0o600)  # 상태 파일은 소유자만
        self.f = os.fdopen(fd, "a+b")
        self.locked = False
        if os.name == "nt":
            import msvcrt
            for _ in range(LOCK_TRIES):  # 최대 약 5초
                try:
                    self.f.seek(0)
                    msvcrt.locking(self.f.fileno(), msvcrt.LK_NBLCK, 1)
                    self.locked = True
                    break
                except OSError:
                    time.sleep(0.01)
        else:
            import fcntl
            for _ in range(LOCK_TRIES):
                try:
                    fcntl.flock(self.f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    self.locked = True
                    break
                except OSError:
                    time.sleep(0.01)
        if self.strict and not self.locked:
            self.f.close()
            raise TimeoutError("잠금 실패")
        return self

    def __exit__(self, *a):
        if os.name == "nt" and self.locked:
            import msvcrt
            try:
                self.f.seek(0)
                msvcrt.locking(self.f.fileno(), msvcrt.LK_UNLCK, 1)
            except OSError:
                pass
        self.f.close()


def log_event(event: dict) -> None:
    """감사 로그: 각 줄에 이전 줄의 해시(prev)와 자신의 해시(hash)를 넣는다(위·변조·중간 삭제 탐지).
    파일 회전 시에도 체인은 이어진다(새 파일 첫 줄의 prev = 이전 파일 마지막 hash)."""
    HOME.mkdir(mode=0o700, parents=True, exist_ok=True)
    event = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), **_redact_obj(event)}
    with _lock, _FileLock(HOME / "events.lock") as lk:
        prev = _last_hash(EVENTS_PATH) if EVENTS_PATH.exists() else _last_hash(EVENTS_PATH.with_suffix(".jsonl.1"))
        head = _read_head()
        try:
            if EVENTS_PATH.exists() and EVENTS_PATH.stat().st_size > LOG_MAX:
                os.replace(EVENTS_PATH, EVENTS_PATH.with_suffix(".jsonl.1"))
                head["oldest_prev"] = _first_prev(EVENTS_PATH.with_suffix(".jsonl.1"))  # 회전으로 정상 폐기된 앞부분
        except OSError:
            pass
        if not lk.locked:
            event["unlocked"] = True  # 잠금 실패를 숨기지 않는다(체인 갈라짐 원인 추적용)
        event["prev"] = prev
        event["hash"] = _event_hash(prev, event)
        fd = os.open(EVENTS_PATH, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o600)
        with os.fdopen(fd, "ab") as f:
            f.write((json.dumps(event, ensure_ascii=False) + "\n").encode("utf-8"))
        if "oldest_prev" not in head:  # 앵커 도입 시점: 현재 남아 있는 가장 오래된 체인 줄을 기준으로
            old = EVENTS_PATH.with_suffix(".jsonl.1")
            head["oldest_prev"] = _first_prev(old if old.exists() else EVENTS_PATH)
        head.update(last=event["hash"], count=head.get("count", 0) + 1, ts=event["ts"])
        try:
            from . import anchor
            s = anchor.sign(head)
            if s:
                head["sig"] = s
            else:
                head.pop("sig", None)
        except Exception:  # noqa: BLE001
            pass
        _write_head(head)
        head_snap = dict(head)
    try:  # 외부 앵커(상태 폴더 밖·시스템 로그·웹훅)는 파일 잠금 밖에서 실행해 체인 갈라짐을 막는다
        from . import anchor
        anchor.publish(head_snap)
    except Exception:  # noqa: BLE001
        pass


HEAD_PATH = None  # 테스트에서 바꿀 수 있게 함수 안에서 계산


def _head_path():
    return HEAD_PATH or (HOME / "events.head.json")


def _read_head() -> dict:
    try:
        return json.loads(_head_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _write_head(head: dict) -> None:
    """마지막 해시 기록(끝부분 삭제·체인 전체 재작성 탐지용 앵커). 같은 사용자 권한의 공격자는
    이 파일도 고칠 수 있다 → anchor.py가 상태 폴더 밖(앵커 파일·시스템 로그·웹훅)에도 남기고, 키가 있으면 서명한다."""
    try:
        tmp = _head_path().with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(json.dumps(head).encode("utf-8"))
        os.replace(tmp, _head_path())
    except OSError:
        pass


def _first_prev(path) -> str | None:
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for ln in f:
                try:
                    e = json.loads(ln)
                except ValueError:
                    continue
                if "hash" in e:
                    return e.get("prev")
    except OSError:
        pass
    return None


def verify_log(paths=None) -> dict:
    """해시 체인 검증. 체인 도입 전 줄(hash 없음)은 '체인 이전'으로 센다.
    기본 경로일 때는 헤드 앵커(events.head.json, 키가 있으면 서명)와 외부 앵커(anchor.py)까지 대조한다."""
    default = paths is None
    paths = paths or [p for p in (EVENTS_PATH.with_suffix(".jsonl.1"), EVENTS_PATH) if p.exists()]
    prev, first_prev, ok, legacy, unlocked, broken = None, None, 0, 0, 0, []
    chain: list[str] = []
    for p in paths:
        for n, ln in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            try:
                e = json.loads(ln)
            except ValueError:
                broken.append(f"{p.name}:{n} JSON 손상")
                continue
            if "hash" not in e:
                if prev is not None:  # 체인이 시작된 뒤의 '해시 없는 줄'은 삽입이다(보안 리뷰 M1)
                    broken.append(f"{p.name}:{n} 체인 중간에 해시 없는 줄(삽입 의심)")
                else:
                    legacy += 1
                continue
            if prev is None:
                first_prev = e.get("prev")
            if prev is not None and e.get("prev") != prev:
                broken.append(f"{p.name}:{n} 이전 줄과 연결 끊김(삭제·삽입 의심)")
            if _event_hash(e.get("prev", ""), e) != e["hash"]:
                broken.append(f"{p.name}:{n} 내용 변조")
            unlocked += bool(e.get("unlocked"))
            prev = e["hash"]
            chain.append(str(e["hash"]))
            ok += 1
    anchored = False
    out = {}
    if default:
        head = _read_head()
        if head.get("last"):
            anchored = True
            if prev != head["last"]:
                broken.append("마지막 기록이 앵커와 다름(끝부분 삭제·체인 재작성 의심)")
            if "oldest_prev" in head and head["oldest_prev"] is not None and first_prev != head["oldest_prev"]:
                broken.append("첫 기록이 앵커와 다름(앞부분 삭제 의심)")
        try:
            from . import anchor
            good = anchor.sig_ok(head) if head.get("last") else None
            if good is False and "sig" in head:
                broken.append("헤드 앵커 서명 불일치(키 없이 다시 쓴 헤드 의심)")
            ext = anchor.verify(chain)
            broken += ext.pop("external_broken")
            out = ext
            if good is False and "sig" not in head:
                out["external_warnings"].append("헤드 앵커에 서명이 없음(키를 설정한 뒤 아직 기록이 없거나 서명 없이 다시 쓴 헤드)")
        except Exception as e:  # noqa: BLE001  검증 오류를 '정상'으로 보고하지 않는다
            broken.append(f"외부 앵커 검증 오류({type(e).__name__})")
    return {"verified": ok, "legacy": legacy, "unlocked": unlocked, "anchored": anchored,
            "broken": broken[:50], "intact": not broken, **out}


def alert(action: str, source: str, title: str, findings: list, extra: dict | None = None,
          quiet: bool = False, toast_ok: bool = True) -> None:
    from .engine import redact
    title = redact(title)
    log_event({"action": action, "source": source, "title": title,
               "findings": [f.to_dict() for f in findings], **(extra or {})})
    if not quiet:
        print(f"{COLORS.get(action, '')}{LABEL.get(action, action)}{RESET} {time.strftime('%H:%M:%S')} [{source}] {title}")
        for f in findings[:5]:
            ev = redact(f.evidence[:100]) if f.evidence else ""
            print(f"    {SEV_COLORS.get(f.severity, '')}{f.severity:<8}{RESET} {f.rule_id} {f.message}" + (f"  ← {ev}" if ev else ""))
    if not toast_ok:
        return
    cfg = load_config()["notify"]
    order = ["INFO", "ALLOW", "WARN", "BLOCK"]
    if cfg.get("toast") is True and action in order and order.index(action) >= order.index(cfg.get("min_action", "WARN")):
        top = findings[0].message if findings else ""
        toast(f"AgentGuard {LABEL.get(action, action).strip()}: {source}", f"{title[:80]}\n{top}", key=source)
