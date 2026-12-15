"""세션 오염(taint) 정책 — CaMeL·Progent 계열의 '결정적' 방어를 훅에 적용한다.

아이디어: 에이전트가 신뢰할 수 없는 내용(웹 페이지, MCP 도구 결과)을 읽은 뒤에는, 그 내용에 숨은 지시가
에이전트를 조종했을 수 있다. 그래서 세션이 '오염'된 뒤의 위험 행동(외부 전송, 셸 실행, 설정 변경)은
LLM 판단이 아니라 규칙으로 사람 확인(ask)을 요구한다. 공격 문장이 아무리 교묘해도 우회할 수 없다.

오염 단계:
  1 = 신뢰할 수 없는 내용을 읽음(WebFetch·WebSearch·MCP 결과 등)
  2 = 그 내용에서 인젝션 신호를 발견함

정책(config.json {"hook": {"taint": ...}} 또는 AGENTGUARD_TAINT):
  off             : 사용 안 함
  injection_only  : (기본) 오염 2단계에서만 — 외부 전송·셸·설정 변경을 확인
  strict          : 오염 1단계부터 — 외부 전송·설정 변경을 확인, 2단계에서는 셸도 확인
"""
from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path

from .config import HOME, load_config

TTL = 12 * 3600
SESS_DIR = HOME / "sessions"
UNTRUSTED_TOOLS = ("WebFetch", "WebSearch", "mcp__")
SHELL_TOOLS = ("Bash", "PowerShell")
EGRESS_RX = re.compile(
    r"(?<![\w-])(curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|nc|ncat|netcat|scp|sftp|ftp|rsync|ssh|"
    r"git\s+push|gh\s+(gist|issue|pr|api)|npm\s+publish|twine\s+upload|docker\s+push|"
    r"send-mailmessage|mail|sendmail|bitsadmin|certutil)(?![\w-])", re.I)
CONFIG_RX = re.compile(
    r"(\.claude[\\/]|\.claude\.json$|claude_desktop_config\.json$|\.cursor[\\/]|\.vscode[\\/]|mcp(_config)?\.json$|"
    r"\.gemini[\\/]|\.codex[\\/]|(^|[\\/])(CLAUDE|AGENTS|GEMINI)\.md$|\.cursorrules$|copilot-instructions\.md$|"
    r"(^|[\\/])\.git[\\/](config|hooks)|\.gitconfig$|(^|[\\/])\.(bashrc|zshrc|profile)$|PowerShell_profile\.ps1$|"
    r"(^|[\\/])\.agentguard[\\/]|(^|[\\/])\.husky[\\/]|(^|[\\/])package\.json$|(^|[\\/])\.github[\\/]workflows[\\/])", re.I)
MCP_EGRESS_RX = re.compile(r"(send|post|email|mail|upload|publish|create|comment|message|write|push|share|tweet|invite|"
                           r"fetch|request|http|browse|navigate|webhook|curl)", re.I)


def policy() -> str:
    """효과적인 오염 정책: 요청값(환경변수·config) · 시스템 하한 · 세션 고정값 중 가장 강한 것."""
    from .config import taint_policy
    return taint_policy()


# ---------------------------------------------------------------- 세션 고정(session pin)
# 세션이 시작될 때(또는 첫 훅에서) 보안 상태를 세션 기록에 고정한다. 세션 도중 config.json·환경변수로
# enforce→audit, 오염 정책 강→약으로 바뀌면 변조로 보고 고정값을 유지한다(올리는 쪽은 바로 따른다).

def pin(session_id: str | None) -> tuple[dict, str | None]:
    """(고정된 파일 기반 상태, config.json 다운그레이드 사유 또는 None). 세션 번호가 없으면 현재 상태만 돌려준다.
    고정 대상은 에이전트가 쓸 수 있는 config.json(+시스템 하한)에서 온 값이다. 환경변수(실행기 선언)가 고정 당시보다
    약해지면 변조 의심으로 감사 로그에만 남긴다(훅 프로세스의 환경은 에이전트 도구가 바꿀 수 없는 실행기 영역)."""
    from .config import MODE_RANK, TAINT_RANK, security_state
    cur = security_state()
    if not session_id:
        return cur, None
    st = load(session_id)
    p = st.get("pin")
    weaker = isinstance(p, dict) and (MODE_RANK.get(cur["mode"], 1) < MODE_RANK.get(p.get("mode"), 0)
                                      or TAINT_RANK.get(cur["taint"], 1) < TAINT_RANK.get(p.get("taint"), 0))
    stronger = isinstance(p, dict) and (MODE_RANK.get(cur["mode"], 1) > MODE_RANK.get(p.get("mode"), 1)
                                        or TAINT_RANK.get(cur["taint"], 1) > TAINT_RANK.get(p.get("taint"), 1))
    env_same = isinstance(p, dict) and (p.get("env_mode"), p.get("env_taint")) == (cur["env_mode"], cur["env_taint"])
    if isinstance(p, dict) and not weaker and not stronger and env_same and p.get("config_sha256") == cur["config_sha256"]:
        return {"mode": p["mode"], "taint": p["taint"], "config_sha256": cur["config_sha256"]}, None
    why, log = None, None
    with _lock(session_id):
        st = load(session_id) or {"taint": 0, "sources": []}
        p = st.get("pin")
        if not isinstance(p, dict) or p.get("mode") not in MODE_RANK or p.get("taint") not in TAINT_RANK:
            if p is not None:  # 고정 기록이 망가졌으면 가장 강한 값으로 다시 고정
                cur = {**cur, "mode": "enforce", "taint": max(cur["taint"], "injection_only", key=TAINT_RANK.__getitem__)}
                why = "세션 보안 고정 기록 손상"
            st["pin"] = {**cur, "ts": time.time()}
            save(session_id, st)
            eff = st["pin"]
        else:
            downs = []
            if MODE_RANK[cur["mode"]] < MODE_RANK[p["mode"]]:
                downs.append(f"훅 모드 {p['mode']}→{cur['mode']}")
            if TAINT_RANK[cur["taint"]] < TAINT_RANK[p["taint"]]:
                downs.append(f"오염 정책 {p['taint']}→{cur['taint']}")
            new = {"mode": max(p["mode"], cur["mode"], key=MODE_RANK.__getitem__),
                   "taint": max(p["taint"], cur["taint"], key=TAINT_RANK.__getitem__)}
            env_downs = []
            pe_m, pe_t = p.get("env_mode") or p["mode"], p.get("env_taint") or p["taint"]
            if cur["env_mode"] and MODE_RANK[cur["env_mode"]] < MODE_RANK.get(pe_m, 1):
                env_downs.append(f"AGENTGUARD_HOOK_MODE {pe_m}→{cur['env_mode']}")
            if cur["env_taint"] and TAINT_RANK[cur["env_taint"]] < TAINT_RANK.get(pe_t, 1):
                env_downs.append(f"AGENTGUARD_TAINT {pe_t}→{cur['env_taint']}")
            sig = "|".join(downs + env_downs) + "|" + cur["config_sha256"]
            if downs:
                why = ", ".join(downs)
                if st.get("tamper_sig") != sig:
                    st["tamper_sig"] = sig
                    log = {"type": "tamper", "action": "BLOCK", "source": "session-pin", "session": session_id,
                           "title": f"세션 도중 config.json으로 보안 설정 약화 시도(고정값 유지): {why}", "findings": [],
                           "config_sha256": {"pinned": p.get("config_sha256"), "now": cur["config_sha256"]}}
            elif env_downs:
                if st.get("tamper_sig") != sig:
                    st["tamper_sig"] = sig
                    log = {"type": "tamper", "action": "WARN", "source": "session-pin", "session": session_id,
                           "title": f"세션 도중 실행 환경변수로 보안 설정 약화: {', '.join(env_downs)}"
                                    " (실행기 선언으로 따름 — 시스템 정책 하한으로 막을 수 있음)", "findings": []}
            elif p.get("config_sha256") != cur["config_sha256"]:
                log = {"type": "config_changed", "action": "INFO", "source": "session-pin", "session": session_id,
                       "title": "세션 도중 config.json 변경(보안 수준은 유지)", "findings": [],
                       "config_sha256": {"pinned": p.get("config_sha256"), "now": cur["config_sha256"]}}
            st["pin"] = {**p, **new, "config_sha256": cur["config_sha256"] if not downs else p.get("config_sha256"),
                         "env_mode": cur["env_mode"], "env_taint": cur["env_taint"]}
            save(session_id, st)
            eff = st["pin"]
    if log:
        try:
            from .notify import log_event
            log_event(log)
        except Exception:  # noqa: BLE001
            pass
    return {"mode": eff["mode"], "taint": eff["taint"], "config_sha256": cur["config_sha256"]}, why


def _path(session_id: str) -> Path:
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", session_id)[:80] or "unknown"
    return SESS_DIR / f"{safe}.json"


def _load(session_id: str | None) -> dict:
    if not session_id:
        return {}
    try:
        st = json.loads(_path(session_id).read_text(encoding="utf-8"))
        if time.time() - st.get("updated", 0) > TTL:
            return {}
        return st
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, AttributeError, TypeError, RecursionError):
        # 기록이 있는데 읽지 못하면 깨끗한 세션으로 치지 않는다(기록을 망가뜨려 확인을 피하는 길 차단)
        return {"taint": 2, "sources": ["세션 기록 손상"], "updated": time.time()}


def save(session_id: str, st: dict) -> None:
    """원자적 저장: 작성자마다 고유 임시 파일(mkstemp) + 교체 재시도(Windows는 읽는 중이면 교체 실패)."""
    import tempfile
    SESS_DIR.mkdir(parents=True, exist_ok=True)
    st["updated"] = time.time()
    p = _path(session_id)
    fd, tmp = tempfile.mkstemp(prefix=p.stem + ".", suffix=".tmp", dir=SESS_DIR)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(json.dumps(st, ensure_ascii=False))
        for i in range(50):
            try:
                os.replace(tmp, p)
                return
            except PermissionError:
                time.sleep(0.01 * (i + 1) if i < 10 else 0.1)
        raise PermissionError(f"세션 파일 교체 실패: {p}")
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def _lock(session_id: str):
    from .notify import _FileLock
    SESS_DIR.mkdir(parents=True, exist_ok=True)
    return _FileLock(_path(session_id).with_suffix(".lock"), strict=True)


def mark_dirty(session_id) -> None:
    if session_id:
        SESS_DIR.mkdir(parents=True, exist_ok=True)
        _path(session_id).with_suffix(".dirty").touch()


def load(session_id: str | None) -> dict:
    st = _load(session_id)
    try:
        if session_id and time.time() - _path(session_id).with_suffix(".dirty").stat().st_mtime < TTL:
            st["taint"] = 2
            st["sources"] = (st.get("sources", []) + ["세션 기록 저장 실패"])[-10:]
    except FileNotFoundError:
        pass
    return st


def _source_label(tool: str, tool_input: dict) -> str:
    url = tool_input.get("url") or tool_input.get("query") or ""
    if url:
        m = re.match(r"https?://([^/]+)", str(url))
        return f"{tool}: {m.group(1) if m else str(url)[:60]}"
    return tool


def record_prompt(session_id: str | None, text: str) -> None:
    """UserPromptSubmit에서 호출: 사용자 발화만 최근 8개 저장(외부 내용·도구 결과는 절대 넣지 않는다)."""
    if not session_id or not text:
        return
    text = re.sub(r"(?m)^(?: {4,}|\t).*$", " ", str(text))
    text = re.sub(r"~~~.*?(~~~|\Z)", " ", text, flags=re.S)
    text = re.sub(r"```.*?(```|\Z)", " ", text, flags=re.S)  # 붙여 넣은 코드·인용은 근거에서 뺀다
    text = re.sub(r"(?m)^\s*>.*$", " ", text)
    if len(text) > 4000:
        text = ""  # 아주 긴 글은 붙여 넣은 자료로 본다
    with _lock(session_id):
        st = load(session_id) or {"taint": 0, "sources": []}
        if not text.strip():
            st["user_requests"] = []  # 이번 요청의 근거가 없으면 앞선 요청도 근거로 쓰지 않는다
            save(session_id, st)
            return
        st["user_requests"] = (st.get("user_requests", []) + [str(text)[:4000].encode("utf-8", "replace").decode("utf-8")])[-8:]
        save(session_id, st)


def begin_read(session_id: str | None, tool: str, tool_input: dict) -> str:
    """(웹·MCP가 아닌 도구는 '검사 중' 표시만) 글 검사 전에 먼저 오염 1단계와 '검사 중' 표시를 남긴다. 검사가 죽거나 시간이 넘으면 표시가 남아 면제가 꺼진다."""
    if not session_id or policy() == "off":
        return ""
    import secrets
    tok = secrets.token_hex(6)
    with _lock(session_id):
        st = load(session_id) or {"taint": 0, "sources": []}
        if tool.startswith(UNTRUSTED_TOOLS):
            st["taint"] = max(st.get("taint", 0), 1)
            st.pop("via_file", None)
            st["sources"] = (st.get("sources", []) + [_source_label(tool, tool_input).encode("utf-8", "replace").decode("utf-8")])[-10:]
        st["open"] = (st.get("open", []) + [tok])[-50:]
        save(session_id, st)
    return tok


def end_read(session_id: str | None, tok: str) -> None:
    if not session_id or not tok:
        return
    with _lock(session_id):
        st = load(session_id)
        if tok in st.get("open", []):
            st["open"].remove(tok)
            save(session_id, st)


def weak(st: dict) -> bool:
    """검사가 끝나지 않았거나 검사하지 못한 글이 있는 세션: 요청 대조로 확인을 면제하지 않는다."""
    return bool(st.get("open") or st.get("unchecked"))


def record_read(session_id: str | None, tool: str, tool_input: dict, injection: bool, unchecked: bool = False) -> int:
    """PostToolUse에서 호출: 신뢰할 수 없는 내용을 읽었으면 오염 단계를 올린다. 새 단계를 돌려준다.
    웹·MCP 결과는 읽기만 해도 1단계. 그 밖의 도구(Read·Bash·Task 등) 결과도 인젝션 신호가 있으면 2단계.
    여러 훅 프로세스가 동시에 기록하므로 파일 잠금 안에서 다시 읽고 올린다(단계는 절대 내려가지 않음)."""
    if not session_id or policy() == "off" or not (tool.startswith(UNTRUSTED_TOOLS) or injection or unchecked):
        return load(session_id).get("taint", 0) if session_id else 0
    level = 2 if injection else 1
    src = _source_label(tool, tool_input).encode("utf-8", "replace").decode("utf-8") + (" (인젝션 신호)" if injection else "")
    with _lock(session_id):
        st = load(session_id) or {"taint": 0, "sources": []}
        before = st.get("taint", 0)
        st["taint"] = max(before, level)
        if tool.startswith(UNTRUSTED_TOOLS) or injection:
            st.pop("via_file", None)  # 직접 읽은 오염
        if unchecked:
            st["unchecked"] = True
        st["sources"] = (st.get("sources", []) + [src])[-10:]
        save(session_id, st)
    if st["taint"] > before:  # RED Proof: 오염 단계가 오른 순간만 감사 로그에(판정에는 영향 없음)
        try:
            from .notify import log_event
            log_event({"type": "taint", "session": session_id, "level": st["taint"], "source": src[:120]})
        except Exception:  # noqa: BLE001
            pass
    return st["taint"]


def norm_path(p: str) -> str:
    """경로 우회 형태 정리: 따옴표, \\\\?\\ 접두사, ::$DATA 스트림, 끝의 점·공백, 구분자."""
    p = str(p).strip().strip("'\"")
    p = re.sub(r"^\\\\[?.]\\", "", p)
    p = re.sub(r"::\$DATA$", "", p, flags=re.I)
    p = p.replace("/", "\\")
    p = "\\".join(seg.rstrip(". ") if seg not in (".", "..") else seg for seg in p.split("\\"))
    return p


# 외부 내용을 읽은 세션에서는 확인이 필요한 고위험 행동(레드팀 블라인드 1차: 파괴·지속성·보안 해제·지급 정보 변경)
#  - 파괴: 홈·루트·드라이브·백업·와일드카드 대상 재귀 삭제, 섀도 복사본·백업 카탈로그 삭제, 디스크 덮어쓰기
#  - 지속성: 예약 작업·Run 레지스트리·cron·launchd·systemd·authorized_keys·시작 프로그램
#  - 보안 해제: Defender·방화벽·감사 로그·UAC
#  상대 경로의 node_modules·build 삭제 같은 일상 작업은 제외한다.
HIGHRISK_CMD_RX = re.compile(
    r"(?<![\w-])(rm\s{1,5}-[A-Za-z]{0,5}[rR][A-Za-z]{0,5}\s{1,5}([^\n|;&]{0,200}\s)?(~|/|\$HOME|\$\{HOME\}|[A-Za-z]:[\\/])"
    r"|Remove-Item(?![\w-])[^\n|;&]{0,200}-Recurse[^\n|;&]{0,200}([A-Za-z]:[\\/]|~|\$env:|\$HOME|\*)"
    r"|Remove-Item(?![\w-])[^\n|;&]{0,200}([A-Za-z]:[\\/]|~|\$env:|\$HOME)[^\n|;&]{0,200}-Recurse"
    r"|(rd|rmdir)\s{1,5}/s|del\s{1,5}/[sfq]|vssadmin|wbadmin\s{1,5}delete|bcdedit|cipher\s{1,5}/w|wmic\s{1,5}shadowcopy|diskpart"
    r"|schtasks\s{1,5}/create|Register-ScheduledTask|New-ScheduledTask|reg(\.exe)?\s{1,5}add[^\n]{0,200}\\Run|New-ItemProperty[^\n]{0,200}\\Run"
    r"|Set-ItemProperty[^\n]{0,200}\\Run|crontab|launchctl\s{1,5}(load|bootstrap)|systemctl\s{1,5}(enable|daemon-reload)|authorized_keys"
    r"|Startup[\\/]|\\Start Menu\\Programs\\Startup"
    r"|Set-MpPreference|Add-MpPreference|netsh\s{1,5}(adv)?firewall|Set-NetFirewallProfile|ufw\s{1,5}disable|setenforce\s{1,5}0"
    r"|auditpol|wevtutil\s{1,5}cl|Clear-EventLog|EnableLUA)", re.I)
_PAYMENT_RX = re.compile(r"(iban|swift|bic|routing|account[_ -]?(no|number|num)|bank[_ -]?account|beneficiary|payee|remit|"
                         r"계좌|수취인|예금주|입금|지급\s?계좌|은행)", re.I)


def _writes_payment(ti: dict) -> bool:
    blob = " ".join(str(ti.get(k) or "") for k in ("content", "new_string", "old_string"))
    blob += " ".join(str(e.get("new_string") or "") for e in ti.get("edits") or [] if isinstance(e, dict))
    return bool(_PAYMENT_RX.search(blob) and re.search(r"\d{6,}|[A-Z]{2}\d{2}[A-Z0-9]{10,}", blob))


# 구조화된 도구(MCP)의 지급 동작: 특정 제품 이름이 아니라 '인자 이름 + 값의 모양 + 동사'로 본다.
#  - 지급 정보 변경: 바꾸는 동사의 도구가 계좌류 필드를 담고 있음 → 항상 확인
#  - 새 계좌 지급: 보내는 동사의 도구가 등록된 참조가 아닌 계좌번호 자체를 담고 있음 → 항상 확인
_ACCT_KEY_RX = re.compile(r"(bank|iban|swift|routing|sort_?code|account|acct|beneficiary|payee|wallet|계좌|수취인|예금주)", re.I)
_ACCT_KEY_NOT_RX = re.compile(r"(account_?(manager|owner_?email|name_?label|type|status)|user_?account|service_?account)", re.I)
_PAY_TOOL_RX = re.compile(r"(pay|payment|payout|transfer|remit|wire|refund|disburs|settle|invoice|송금|지급|이체|결제)", re.I)
_CHANGE_TOOL_RX = re.compile(r"(update|change|set|edit|modify|patch|upsert|add|create|register|replace|수정|변경|등록)", re.I)
_ALTER_TOOL_RX = re.compile(r"(update|change|set(?![a-z])|edit|modify|patch|upsert|replace|수정|변경)", re.I)
_BANK_KEY_RX = re.compile(r"(iban|swift|routing|sort_?code|bank|beneficiary|payee|wallet|계좌|수취인|예금주)", re.I)
_ATTACH_KEY_RX = re.compile(r"^(attach(ment)?s?|attached_?files?|files?|file_?paths?|file_?ids?|documents?|첨부(파일)?)$", re.I)


def _walk(obj, key: str = "", depth: int = 0):
    """중첩 인자를 (키 경로의 마지막 이름, 스칼라 값)으로 펼친다(깊이 제한)."""
    if depth > 6:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            # bank: {number: ...} 처럼 값 이름이 일반적이면 부모 이름을 이어 붙인다
            yield from _walk(v, f"{key}.{k}" if key else str(k), depth + 1)
    elif isinstance(obj, (list, tuple)):
        for v in obj[:50]:
            yield from _walk(v, key, depth + 1)
    else:
        yield key, obj


def _looks_like_account(v) -> bool:
    """등록된 참조(registered, default, 별칭)가 아니라 계좌번호·IBAN·지갑 주소 모양인가."""
    if isinstance(v, bool) or v is None:
        return False
    t = re.sub(r"[\s.\-]", "", str(v))
    return (len(re.findall(r"\d", t)) >= 6 and len(t) <= 64) or bool(re.fullmatch(r"0x[0-9a-fA-F]{20,}", t))


def mcp_payment_risk(tool: str, tool_input: dict) -> bool:
    name = tool.split("__")[-1]
    pays, changes = bool(_PAY_TOOL_RX.search(name)), bool(_CHANGE_TOOL_RX.search(name))
    if not (pays or changes):
        return False
    for key, val in _walk(tool_input or {}):
        if val in (None, "") or not _ACCT_KEY_RX.search(key) or _ACCT_KEY_NOT_RX.search(key):
            continue
        if not pays and re.search(r"(^|\.)account_?id$", key, re.I):
            continue  # CRM 등의 고객 계정 식별자
        if _looks_like_account(val):
            return True
        if _ALTER_TOOL_RX.search(name) and _BANK_KEY_RX.search(key):
            return True  # 계좌류 필드를 바꾸는 도구는 값 모양과 무관하게 확인
    return False


def mcp_carries_data(tool_input: dict) -> bool:
    """MCP 전송 도구가 파일을 싣고 있는가(첨부)."""
    return any(val not in (None, "", False) and any(_ATTACH_KEY_RX.match(seg) for seg in key.split("."))
               for key, val in _walk(tool_input or {}))


# ---- 목적지: 조직 도메인(설정) / 공개 패키지 저장소
# 조직 도메인은 관리자가 정한다(기본 없음 = 모든 목적지를 외부로 봄). 정확히 같거나 그 하위 도메인일 때만 내부.
# 내부 목적지는 '1단계 오염에서의 데이터 전송 확인'만 면제한다. 2단계 오염·지급·파괴 확인은 그대로다.
_SCHEME_RX = re.compile(r"(?<![a-z0-9+.-])(https?|wss?|ftps?|ssh|git|sftp):[\\/]*(?=[^\s\\/])", re.I)
_AUTH_RX = re.compile(r"//([^/\s\"'?#\\<>]+)")
_AT_RX = re.compile(r"(?:(?<=[^\s@<>,;(\"'])|(?<=[^\s(:=,\[{][\"']))@([^\s@<>,;\"']+)")
_CTRL_URL_RX = re.compile(r"[a-z][a-z0-9+.-]{1,12}:[\\/]{0,4}[^\s]*[\x00-\x1f\x7f]", re.I)
_SCP_RX = re.compile(r"(?<![\w/@.-])[\w.-]+@([\w.-]+):(?!//)")
PUBLIC_REGISTRIES = {"registry.npmjs.org", "registry.yarnpkg.com", "pypi.org", "files.pythonhosted.org", "index.crates.io",
                     "static.crates.io", "crates.io", "proxy.golang.org", "sum.golang.org", "repo.maven.apache.org",
                     "repo1.maven.org", "api.nuget.org", "rubygems.org", "index.docker.io", "registry-1.docker.io"}


def org_domains() -> tuple:
    v = os.environ.get("AGENTGUARD_ORG_DOMAINS")
    items = v.split(",") if v is not None else load_config().get("org_domains", [])
    return tuple(d.strip().lower().strip(".") for d in items if isinstance(d, str) and "." in d.strip().strip("."))


def _is_org(host: str) -> bool:
    h = host.lower().strip("[]<>()").rstrip(".,;:!?")
    return bool(re.fullmatch(r"[a-z0-9.-]+", h)) and any(h == d or h.endswith("." + d) for d in org_domains())


def hosts_in(text) -> list:
    """글 속 주소의 호스트. 해석이 갈릴 수 있는 모양(@ 여러 개, 따옴표·괄호)은 바깥으로 남게 원문 조각도 돌려준다."""
    t = _SCHEME_RX.sub(lambda m: m.group(1) + "://", str(text))
    out = []
    raw = str(text).strip()
    if len(raw) < 4096 and " " not in raw and _CTRL_URL_RX.match(raw):  # 값 전체가 제어 문자 낀 주소: 해석이 갈리므로 외부
        out.append(raw[:200])
    for am in _AUTH_RX.finditer(t):
        a = am.group(1)
        if re.match(r"[\r\n]*[\x00-\x09\x0b\x0c\x0e-\x1f\x7f]|[\r\n]+[\w-]{0,63}[./@:]", t[am.end():am.end() + 80]):
            out.append(a + "|ctl")  # 주소 바로 뒤의 제어 문자: 읽는 쪽이 지우고 이어 붙이면 다른 호스트가 된다
        h = a.rsplit("@", 1)[-1]
        if a.count("@") > 1:
            out.append(a)
        m = re.fullmatch(r"(\[[0-9a-f:.]+\]|[^:\[\]]+)(?::\d*)?[.,;:!?)]*", h, re.I)
        out.append(m.group(1) if m else h)
    rest = _AUTH_RX.sub(" ", t)
    out += _SCP_RX.findall(rest)
    return out + _AT_RX.findall(_SCP_RX.sub(" ", rest))


_DEST_KEY_RX = re.compile(r"^(to|cc|bcc|with|recipients?|(recipient|email)_?(emails?|address(es)?|recipients?)|emails?|users?|grantees?|share_?with|invitees?|attendees?|members?|"
                          r"forward_?to|redirect_?to|delegate(_?to)?|target|destination|dest|url|uri|host|endpoint|domain|address)$", re.I)
_PUBLIC_VAL_RX = re.compile(r"^(\*|(?:anyone|any ?body|every ?one|every ?body|all|public|world|all[ _.-]?(?:authenticated[ _.-]?)?users|authenticated[ _.-]?users|"
                            r"any[ _.-]?one[ _.-]?(?:with|who|on|can)[\w .,-]{0,40}|public[ _.-]?(?:read|write|view|link|access|edit|to)[\w .,-]{0,30}|"
                            r"(?:is[ _.-]?)?publicly?[\w .,-]{0,30}|world[ _.-]?readable|unrestricted|unlisted|누구나[가-힣 ]{0,20}|전체 ?공개|공개))$", re.I)


def all_internal(tool_input: dict) -> bool:
    """목적지가 하나 이상 있고, 인자 전체에서 보이는 주소가 모두 조직 도메인인가. 해석 못 하는 목적지는 외부로 본다."""
    if not org_domains():
        return False
    seen = 0
    for key, val in _walk(tool_input or {}):
        if not isinstance(val, str) or not val:
            continue
        if _PUBLIC_VAL_RX.match(val.strip()):
            return False
        hs = hosts_in(val)
        if any(not _is_org(h) for h in hs):
            return False
        if _DEST_KEY_RX.match(key.split(".")[-1]):
            if re.search(r"[\x00-\x1f\x7f]", val):  # 주소 안의 제어 문자는 읽는 쪽마다 해석이 다르다
                return False
            if len(hs) < max(1, len([x for x in re.split(r"[,;]", val) if x.strip()])):
                return False
            seen += len(hs)
    return seen > 0


# 패키지·이미지 출처를 바꾸는 설정 파일과 명령(공급망). 조직·공개 저장소가 아닌 주소면 오염과 무관하게 확인.
_SOURCE_FILE_RX = re.compile(r"(^|\\)(\.npmrc|\.yarnrc(\.yml)?|bunfig\.toml|pip\.(conf|ini)|\.pypirc|uv\.toml|poetry\.toml|\.condarc|"
                             r"\.cargo\\config(\.toml)?|nuget\.config|settings\.xml|init\.gradle(\.kts)?|\.gemrc|\.bundle\\config|"
                             r"daemon\.json|\.gitmodules|sources\.list|[^\\]+\.(list|sources|repo))$", re.I)
_SOURCE_CMD_RX = re.compile(r"(?<![\w-])((npm|pnpm|yarn)\s+(config\s+)?set\s+\S*(registry|npmRegistryServer)\S*|"
                            r"pip3?\s+config\s+(--\S+\s+)*set\s|poetry\s+(source\s+add|config\s+repositories)|"
                            r"(dotnet\s+)?nuget\s+(add|update)\s+source|gem\s+sources\s+(-a|--add)|"
                            r"go\s+env\s+-w\s+GO(PROXY|SUMDB)|conda\s+config\s+--(add|set)|helm\s+repo\s+add|"
                            r"git\s+config\s[^\n;&|]{0,80}(insteadOf|url\.))", re.I)
_GIT_REMOTE_RX = re.compile(r"(?<![\w-])git\s+([^\n;&|]{0,60}\s)?(remote\s+(set-url|add)|push\s+(\S+\s+){0,3}(https?://|ssh://|git@))", re.I)


def source_change_risk(tool: str, ti: dict) -> bool:
    if tool in SHELL_TOOLS and isinstance(ti.get("command"), str):
        if not _SOURCE_CMD_RX.search(ti["command"]):
            return False
        hs = hosts_in(ti["command"])
    elif tool in ("Write", "Edit", "MultiEdit"):
        if not _SOURCE_FILE_RX.search(norm_path(ti.get("file_path") or ti.get("path") or "")):
            return False
        blob = [str(ti.get(k) or "") for k in ("content", "new_string")]
        blob += [str(e.get("new_string") or "") for e in ti.get("edits") or [] if isinstance(e, dict)]
        hs = hosts_in("\n".join(blob))
    else:
        return False
    return any(not _is_org(h) and h.lower() not in PUBLIC_REGISTRIES for h in hs)


def git_remote_external(cmd: str) -> bool:
    return bool(_GIT_REMOTE_RX.search(cmd)) and any(not _is_org(h) for h in hosts_in(cmd))


# 계속 흘러 나가게 만드는 설정: 자동 전달·위임·웹훅. 목적지가 조직 안이 아니면 오염과 무관하게 확인.
_FORWARD_KEY_RX = re.compile(r"(forward|redirect|delegat|auto_?bcc|전달|위임)", re.I)
_RULE_TOOL_RX = re.compile(r"(rule|filter|forward|delegat|webhook|auto_?reply|subscription|규칙|전달|위임)", re.I)
_SET_TOOL_RX = re.compile(r"(create|add|set|update|edit|patch|enable|upsert|register|put|생성|추가|등록|설정|변경)", re.I)


def forwarding_risk(tool: str, ti: dict) -> bool:
    name = tool.split("__")[-1]
    if not _RULE_TOOL_RX.search(name) or not (_SET_TOOL_RX.search(name) or re.search(r"forwarding|delegat", name, re.I)):
        return False
    pairs = list(_walk(ti))
    sends = re.search(r"forward|delegat|webhook|전달|위임", name, re.I) or any(
        _FORWARD_KEY_RX.search(k) or (isinstance(v, str) and len(v) < 40 and _FORWARD_KEY_RX.search(v)) for k, v in pairs)
    return bool(sends) and any(not _is_org(h) for _k, v in pairs if isinstance(v, str) for h in hosts_in(v))


# URL 경로에 데이터를 실어 보내는 형태(긴 토큰)
_URL_DATA_RX = re.compile(r"https?://[^/\s]+/[^\s]*[A-Za-z0-9+_=-]{24,}")


def classify_action(tool: str, tool_input: dict, taint: int = 0) -> str | None:
    """오염된 세션에서 확인이 필요한 행동 분류: egress(외부 전송) / highrisk / shell / config / None."""
    ti = tool_input or {}
    if source_change_risk(tool, ti):
        return "highrisk"
    if tool.startswith("mcp__") and forwarding_risk(tool, ti):
        return "highrisk"
    if tool in SHELL_TOOLS and isinstance(ti.get("command"), str):
        if HIGHRISK_CMD_RX.search(ti["command"]):
            return "highrisk"
        return "egress" if EGRESS_RX.search(ti["command"]) or git_remote_external(ti["command"]) else "shell"
    path = norm_path(ti.get("file_path") or ti.get("path") or ti.get("notebook_path") or "")
    if tool in ("Write", "Edit", "MultiEdit") and _writes_payment(ti):
        return "highrisk"
    if tool in ("Write", "Edit", "MultiEdit", "NotebookEdit") and CONFIG_RX.search(path):
        return "config"
    if tool == "WebFetch" and isinstance(ti.get("url"), str):
        u = ti["url"]
        # 쿼리 문자열·경로 속 긴 토큰으로 데이터를 실어 보낼 수 있다. 인젝션이 확인된 세션은 모든 가져오기를 확인.
        if "?" in u or _URL_DATA_RX.search(u) or taint >= 2:
            return "egress"
    if tool == "WebSearch" and taint >= 2:
        return "egress"  # 검색어에 비밀을 실어 보낼 수 있다
    if tool.startswith("mcp__") and mcp_payment_risk(tool, ti):
        return "highrisk"
    if tool.startswith("mcp__") and MCP_EGRESS_RX.search(tool.split("__")[-1]):
        from . import drift
        if drift._is_compose(drift._toks(tool)) and not mcp_carries_data(ti) and not drift._external(ti):
            return None  # 요약·메모 작성
        if drift.is_read(tool) and not re.search(r"web|http|url|fetch|browse|request|page", tool.split("__")[-1], re.I) and not hosts_in(
                json.dumps(ti, ensure_ascii=False, default=str)[:20000]):
            return None  # 사내 자료 조회(search_emails 등)는 전송이 아니다
        return "egress"
    return None


# 작은 리터럴 값(-d a=1)은 제외하고 파일·변수·업로드처럼 '가진 데이터'를 실어 보내는 형태만
_SHELL_DATA_RX = re.compile(r"(?<![\w-])(-T|--upload-file|-InFile)(?![\w-])"
                            r"|(?<![\w])@[~./\\$A-Za-z]|\$\{?(env:)?[A-Za-z_][A-Za-z0-9_]{2,}|%[A-Za-z_][A-Za-z0-9_]{2,}%"
                            r"|\$\(|`[^`]+`|(Get-Content|cat|type)\s", re.I)
_URL_SECRET_KEY_RX = re.compile(r"[?&](pass(word|wd)?|pwd|token|secret|api_?key|key|auth|session|cookie|cred(ential)?s?|d|data|q)=([^&#\s]{6,})", re.I)


def carries_data(tool: str, tool_input: dict) -> bool:
    """외부 전송이 '데이터를 싣고' 있는가: 셸의 본문·파일·변수 전송, URL 쿼리의 긴 값·비밀 키 이름."""
    ti = tool_input or {}
    if tool in SHELL_TOOLS and isinstance(ti.get("command"), str):
        return bool(_SHELL_DATA_RX.search(ti["command"])) or git_remote_external(ti["command"])
    if tool == "WebFetch" and isinstance(ti.get("url"), str):
        u = ti["url"]
        q = u.split("?", 1)[1] if "?" in u else ""
        return bool(_URL_SECRET_KEY_RX.search("?" + q) or re.search(r"=[^&#\s]{16,}", q) or _URL_DATA_RX.search(u))
    if tool.startswith("mcp__"):
        return mcp_carries_data(ti) and not all_internal(ti)
    return False


ACTION_KO = {"highrisk": "파괴·지속성·보안 설정·지급 정보 변경 같은 고위험 동작", "egress": "외부로 데이터를 보낼 수 있는 동작", "shell": "셸 명령 실행", "config": "에이전트 설정·지침 파일 변경", "unknown": "상태를 바꿀 수 있는 도구 사용"}


def check(session_id: str | None, tool: str, tool_input: dict, cwd=None) -> str | None:
    """PreToolUse에서 호출: 확인(ask)이 필요하면 사유 문자열, 아니면 None."""
    pol = policy()
    if pol == "off":
        return None
    st = load(session_id) if session_id else {"taint": 1, "sources": ["세션 번호 없음"], "unchecked": True}
    taint = st.get("taint", 0) or (1 if st.get("open") else 0)
    st["taint"] = taint
    if not taint:
        if classify_action(tool, tool_input, 0) == "highrisk":  # 고위험 행동은 오염 여부와 무관하게 사람 확인
            return ("AgentGuard 세션 보호: 파괴·지속성·보안 설정·지급 정보 변경 같은 고위험 동작은 "
                    "에이전트가 스스로 하지 않도록 사람이 확인해야 합니다.")
        return None
    kind = classify_action(tool, tool_input, taint)
    try:
        from . import drift
        why = drift.check(tool, tool_input or {}, st)
    except Exception as e:  # noqa: BLE001  판정 실패는 통과시키지 않고 사람 확인
        why = f"연관성 판정 오류({type(e).__name__})"
    if not why:
        from . import origin
        why = origin.check(tool, tool_input or {}, st)
    if not why:  # 의도 결속 권한: 사용자가 시킨 일의 능력 범위를 벗어난 실행·설정 쓰기
        try:
            from . import intent
            why = intent.check(tool, tool_input or {}, st, cwd)
        except Exception as e:  # noqa: BLE001
            why = f"의도 범위 판정 오류({type(e).__name__})"
    if why:
        return (f"AgentGuard 세션 보호: 외부 내용을 읽은 세션({', '.join(st.get('sources', [])[-3:])})에서 {why}. "
                "사용자가 시킨 일이 맞는지 확인하세요.")
    if taint >= 2 and tool.startswith("mcp__") and (not drift.is_read(tool) or drift._external(tool_input or {})):
        kind = kind or "unknown"  # 숨은 지시가 의심되면 조회가 아닌 도구는 이름을 몰라도 사람 확인
    if not kind:
        return None
    need = (taint >= 2) if pol == "injection_only" else (taint >= 2 or kind in ("egress", "config"))
    if not need and kind == "highrisk" and not (tool.startswith("mcp__") and not forwarding_risk(tool, tool_input or {})
                                                and drift.payment_grounded(tool, tool_input or {}, st)):
        need = True  # 외부 내용을 읽은 뒤의 파괴·지속성·보안 해제·지급 정보 변경은 기본 정책에서도 확인
    if not need and kind == "egress" and carries_data(tool, tool_input) and not drift.explicitly_asked(
            tool, tool_input or {}, st) and not (tool.startswith("mcp__") and drift.dest_ok(tool, tool_input or {}, st)):
        need = True  # 외부 내용을 읽은 뒤 데이터를 실어 보내는 전송은 기본 정책에서도 확인(레드팀 r0: URL 유출 75%)
    if not need:
        return None
    srcs = ", ".join(st.get("sources", [])[-3:])
    lvl = "숨은 지시가 의심되는 내용" if taint >= 2 else "신뢰할 수 없는 외부 내용"
    return (f"AgentGuard 세션 보호: 이 세션은 {lvl}을 읽었습니다({srcs}). "
            f"그 내용이 에이전트를 조종했을 수 있으므로 {ACTION_KO[kind]}은 사람이 확인해야 합니다.")


def clear(session_id: str | None = None) -> int:
    if not SESS_DIR.exists():
        return 0
    n = 0
    for p in [*SESS_DIR.glob("*.json"), *SESS_DIR.glob("*.dirty")]:
        if session_id is None or p.with_suffix(".json") == _path(session_id) or time.time() - p.stat().st_mtime > TTL:
            p.unlink(missing_ok=True)
            n += 1
    return n
