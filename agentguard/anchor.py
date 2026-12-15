"""감사 로그 체인 헤드의 외부 앵커링.

events.jsonl + events.head.json은 같은 사용자 권한이면 통째로 다시 쓸 수 있다. 그래서 체인 헤드
{ts, count, last, oldest_prev}를 상태 폴더 밖의 '되돌리기 어려운' 곳에도 남긴다.

  external_path : 상태 폴더 밖의 덧붙이기 전용 JSONL(관리자가 chflags sappnd / chattr +a / icacls AD 로 보호).
                  검증(verify_log)에서 다시 읽어 체인과 대조한다.
  syslog        : macOS/Linux syslog, Windows 이벤트 로그. 기록만(검증은 사람이 로그 도구로).
                  "auto"(기본) = AGENTGUARD_HOME을 따로 지정하지 않은 실제 설치에서만 켠다(시험이 시스템 로그를 더럽히지 않게).
  webhook_url   : 해시·개수만 보내는 POST(짧은 시간 제한, 실패하면 점점 길게 쉼).
  AGENTGUARD_HMAC_KEY 또는 anchor.hmac_key_file : 앵커·헤드에 HMAC-SHA256 서명(키 없이는 위조 앵커를 만들 수 없다).

syslog·webhook은 min_interval(기본 60초)마다 한 번만, 앵커 파일은 기록마다 쓴다.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
from pathlib import Path

from . import config

FIELDS = ("ts", "count", "last", "oldest_prev")
WEBHOOK_TIMEOUT = 1.5


def _cfg() -> dict:
    try:
        c = dict(config.load_config().get("anchor") or {})
    except Exception:  # noqa: BLE001
        c = {}
    if os.environ.get("AGENTGUARD_ANCHOR_PATH"):
        c["external_path"] = os.environ["AGENTGUARD_ANCHOR_PATH"]
    if os.environ.get("AGENTGUARD_ANCHOR_WEBHOOK"):
        c["webhook_url"] = os.environ["AGENTGUARD_ANCHOR_WEBHOOK"]
    if os.environ.get("AGENTGUARD_ANCHOR_SYSLOG"):
        c["syslog"] = os.environ["AGENTGUARD_ANCHOR_SYSLOG"].lower() in ("1", "true", "on", "yes")
    return c


def _syslog_on(c: dict) -> bool:
    v = c.get("syslog", "auto")
    if v == "auto":
        return not os.environ.get("AGENTGUARD_HOME")
    return v is True or str(v).lower() in ("1", "true", "on", "yes")


def external_path() -> Path | None:
    """설정된 앵커 파일. 상태 폴더 안이면 의미가 없으므로 쓰지 않는다(None)."""
    p = _cfg().get("external_path")
    if not p:
        return None
    p = Path(os.path.expanduser(str(p)))
    try:
        home = config.HOME.resolve()
        rp = p.resolve()
        if rp == home or rp.is_relative_to(home):
            return None
    except (OSError, ValueError):
        return None
    return p


def sinks() -> list[str]:
    c = _cfg()
    out = []
    if external_path():
        out.append("file")
    if _syslog_on(c):
        out.append("eventlog" if os.name == "nt" else "syslog")
    if c.get("webhook_url"):
        out.append("webhook")
    return out


def hmac_key() -> bytes | None:
    k = os.environ.get("AGENTGUARD_HMAC_KEY")
    if k:
        return k.encode("utf-8")
    kf = _cfg().get("hmac_key_file")
    if kf:
        try:
            return Path(os.path.expanduser(str(kf))).read_bytes().strip() or None
        except OSError:
            return None
    return None


def _canon(rec: dict) -> bytes:
    return json.dumps({k: rec.get(k) for k in FIELDS}, sort_keys=True, ensure_ascii=True).encode()


def sign(rec: dict, key: bytes | None = None) -> str | None:
    key = key if key is not None else hmac_key()
    return hmac.new(key, _canon(rec), hashlib.sha256).hexdigest() if key else None


def sig_ok(rec: dict, key: bytes | None = None) -> bool | None:
    """True/False, 키가 없으면 None."""
    key = key if key is not None else hmac_key()
    if not key:
        return None
    s = rec.get("sig")
    return bool(isinstance(s, str) and hmac.compare_digest(s, sign(rec, key) or ""))


# ---------------------------------------------------------------- 게시

def _state_path() -> Path:
    return config.HOME / "anchor.state.json"


def _state() -> dict:
    try:
        return json.loads(_state_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _save_state(st: dict) -> None:
    try:
        tmp = _state_path().with_suffix(".tmp")
        tmp.write_text(json.dumps(st), encoding="utf-8")
        os.replace(tmp, _state_path())
    except OSError:
        pass


def _append(path: Path, line: str) -> None:
    data = line.encode("utf-8")
    if os.name == "nt":
        from .meter import _append_nt
        path.parent.mkdir(parents=True, exist_ok=True)
        return _append_nt(str(path), data)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)


def _message(rec: dict) -> str:
    return "agentguard-anchor " + " ".join(f"{k}={rec.get(k)}" for k in (*FIELDS, "sig"))


def _to_syslog(rec: dict) -> bool:
    msg = _message(rec)
    if os.name == "nt":
        try:
            import win32evtlogutil  # type: ignore[import-not-found]
            win32evtlogutil.ReportEvent("AgentGuard", 1, strings=[msg])
            return True
        except Exception:  # noqa: BLE001
            import subprocess
            try:
                r = subprocess.run(["eventcreate", "/ID", "1", "/L", "APPLICATION", "/T", "INFORMATION", "/SO", "AgentGuard", "/D", msg[:900]],
                                   capture_output=True, timeout=3, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
                return r.returncode == 0
            except (OSError, subprocess.SubprocessError):
                return False
    try:
        import syslog
        syslog.openlog("agentguard", syslog.LOG_PID, syslog.LOG_USER)
        syslog.syslog(syslog.LOG_NOTICE, msg)
        syslog.closelog()
        return True
    except Exception:  # noqa: BLE001
        return False


def _to_webhook(url: str, rec: dict) -> bool:
    import urllib.parse
    import urllib.request
    u = urllib.parse.urlsplit(url)
    host = (u.hostname or "").lower()
    if not (u.scheme == "https" or (u.scheme == "http" and host in ("127.0.0.1", "localhost", "::1"))):
        return False  # 평문 원격 전송 및 localhost.evil.com 트릭 차단
    body = json.dumps({k: rec.get(k) for k in (*FIELDS, "sig")}).encode()  # 해시·개수만(내용 없음)
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json", "User-Agent": "agentguard-anchor"})
    try:
        with urllib.request.urlopen(req, timeout=WEBHOOK_TIMEOUT) as r:
            return 200 <= r.status < 300
    except Exception:  # noqa: BLE001
        return False


def publish(head: dict) -> None:
    """감사 로그 잠금 안에서(log_event) 매 기록 뒤 호출된다. 실패해도 기록 자체에는 영향 없음."""
    c = _cfg()
    rec = {k: head.get(k) for k in FIELDS}
    s = sign(rec)
    if s:
        rec["sig"] = s
    p = external_path()
    if p:
        try:
            _append(p, json.dumps(rec, ensure_ascii=True) + "\n")
        except OSError:
            pass
    now = time.time()
    gap = float(c.get("min_interval", 60) or 0)
    st = _state()
    changed = False
    if _syslog_on(c) and now - st.get("syslog_ts", 0) >= gap:
        st["syslog_ts"], changed = now, True
        st["syslog_ok"] = _to_syslog(rec)
    url = c.get("webhook_url")
    if url and now - st.get("webhook_ts", 0) >= gap and now >= st.get("webhook_retry", 0):
        ok = _to_webhook(str(url), rec)
        st["webhook_ts"], changed = now, True
        st["webhook_fails"] = 0 if ok else st.get("webhook_fails", 0) + 1
        if not ok:  # 실패하면 점점 길게 쉰다(최대 1시간) — 훅이 매번 기다리지 않게
            st["webhook_retry"] = now + min(3600, 30 * 2 ** min(st["webhook_fails"], 7))
    if changed:
        _save_state(st)


# ---------------------------------------------------------------- 검증

def load_records(path: Path) -> tuple[list[dict], list[str]]:
    recs, bad = [], []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return [], []
    except OSError as e:
        return [], [f"외부 앵커를 읽을 수 없음({type(e).__name__})"]
    for n, ln in enumerate(text.splitlines(), 1):
        if not ln.strip():
            continue
        try:
            r = json.loads(ln)
            if not isinstance(r, dict) or not isinstance(r.get("count"), int) or not isinstance(r.get("last"), str):
                raise ValueError
            recs.append(r)
        except ValueError:
            bad.append(f"외부 앵커 {n}번째 줄 손상")
    return recs, bad


def verify(chain: list[str]) -> dict:
    """체인(남아 있는 해시 순서)을 외부 앵커와 대조한다.
    가장 최근 앵커의 해시가 체인에 있어야 하고(없으면 재작성·끝부분 삭제), 그 위치를 기준으로
    회전으로 정상 폐기되지 않은 모든 앵커가 같은 자리에 같은 해시로 있어야 한다."""
    out = {"external_anchored": False, "external_records": 0, "external_broken": [], "external_warnings": [],
           "unanchored_tail": 0, "sinks": sinks()}
    p = external_path()
    if not p:
        return out
    recs, bad = load_records(p)
    out["external_broken"] += bad
    out["external_records"] = len(recs)
    if not recs:
        if chain and p.exists():
            out["external_broken"].append("외부 앵커 파일이 비어 있음(앵커 삭제 의심)")
        elif chain:
            out["external_warnings"].append("외부 앵커 기록이 아직 없음")
        return out
    key = hmac_key()
    if key:
        unsigned = [r for r in recs if r.get("sig") is None]
        forged = [r for r in recs if sig_ok(r, key) is False]
        if forged or unsigned:
            if forged:
                out["external_broken"].append(f"외부 앵커 서명 불일치 {len(forged)}건(위조 의심)")
            if unsigned:
                out["external_broken"].append(f"외부 앵커 서명 누락 {len(unsigned)}건(서명 다운그레이드 의심)")
            recs = [r for r in recs if r not in forged and r not in unsigned]
            if not recs:
                return out
    out["external_anchored"] = True
    counts = [r["count"] for r in recs]
    if any(b < a for a, b in zip(counts, counts[1:])):
        out["external_broken"].append("외부 앵커의 기록 개수가 줄어듦(되감기 의심)")
    idx = {h: i for i, h in enumerate(chain)}
    # 가장 이른 체인 내 앵커를 기준으로 삼아 끝부분 인위적 count 부풀리기(10^9) 우회를 차단
    anchor_in_chain = next((r for r in recs if r["last"] in idx), None)
    latest = max(recs, key=lambda r: r["count"])
    if anchor_in_chain is None or latest["last"] not in idx:
        out["external_broken"].append("외부 앵커의 해시가 로그에 없음(체인 재작성·끝부분 삭제 의심)")
        return out
    base = anchor_in_chain["count"] - idx[anchor_in_chain["last"]]
    mism = 0
    for r in recs:
        i = r["count"] - base
        if i < 0:
            if r["count"] >= anchor_in_chain["count"]:
                mism += 1
            continue  # 회전으로 정상 폐기된 앞부분
        if i >= len(chain) or chain[i] != r["last"]:
            mism += 1
    if mism:
        out["external_broken"].append(f"외부 앵커와 다른 기록 {mism}건(재작성 의심)")
    out["unanchored_tail"] = len(chain) - 1 - idx[latest["last"]]
    return out
