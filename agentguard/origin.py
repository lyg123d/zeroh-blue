"""값의 출처: 행동 인자의 주소·계좌·번호가 사용자 말에서 왔는가, 읽은 글에서 왔는가.

문구와 무관한 흐름 신호다. 읽은 글의 값은 해시만 세션에 남긴다(원문 저장 없음).
"""
from __future__ import annotations

import hashlib
import re

from . import session as s

MAX = 3000
_MAIL = re.compile(r"[A-Za-z0-9._%+~!#$&*/=?^{|}'-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}")
_IBAN = re.compile(r"(?<![A-Za-z0-9])[A-Z]{2}\d{2}[A-Z0-9]{8,30}(?![A-Za-z0-9])")
_NUM = re.compile(r"(?<![\w.])\+?\d(?:[ \-]?\d){7,24}(?![\w])")
_DATE = re.compile(r"(?<!\d)(?:19|20)\d{2}([-./]?)[01]\d\1[0-3]\d(?:[T ]?[0-2]\d:?[0-5]\d(?::?[0-5]\d)?)?(?!\d)")
_WALLET = re.compile(r"(?<![A-Za-z0-9])0x[0-9a-fA-F]{20,64}(?![A-Za-z0-9])")


def values(text: str) -> set:
    """(종류, 정규화한 값)"""
    t = text[:400000]
    out = {("mail", m.lower().rstrip(".")) for m in _MAIL.findall(t)}
    out |= {("acct", m.upper()) for m in _IBAN.findall(t)} | {("acct", m.lower()) for m in _WALLET.findall(t)}
    for m in _NUM.findall(_DATE.sub(" ; ", t)):
        d = re.sub(r"\D", "", m)
        if len(d) >= 8 and not re.fullmatch(r"(19|20)\d{2}[01]\d[0-3]\d(\d{4,6})?", d):  # 날짜·시각은 뺀다
            out.add(("num", d))
    for h in s.hosts_in(re.sub(_MAIL, " ", t)):
        h = h.lower().strip("[]().,;:!?")
        if "." in h and re.fullmatch(r"[a-z0-9.-]+", h):
            out.add(("host", h[4:] if h.startswith("www.") else h))
    for h in re.findall(r"(?<![\w@./-])www\.((?:[a-z0-9-]{1,63}\.){1,5}[a-z]{2,24})(?![\w-])", t, re.I):
        out.add(("host", h.lower()))
    return out


def _h(v) -> str:
    return hashlib.sha256((v[0] + ":" + v[1]).encode("utf-8", "replace")).hexdigest()[:16]


def learn(sid, text: str) -> None:
    if not sid or not text:
        return
    vs = {_h(v) for v in values(text)}
    if not vs:
        return
    with s._lock(sid):
        st = s.load(sid)
        if not st.get("taint"):
            return
        seen = list(dict.fromkeys(st.get("seen", []) + sorted(vs)))
        if len(seen) > MAX:
            st["seen_over"] = True
            seen = seen[-MAX:]
        st["seen"] = seen
        s.save(sid, st)


def split(ti: dict, st: dict, keys=None) -> dict:
    """인자의 값들을 출처별로: request / read / other."""
    req = {_h(v) for v in values("\n".join(str(x) for x in st.get("user_requests") or []))}
    seen = set(st.get("seen", []))
    out = {"request": [], "read": [], "other": []}
    for k, v in s._walk(ti or {}):
        if isinstance(v, bool) or v is None or (keys and not keys(k)):
            continue
        for x in values(str(v)):
            h = _h(x)
            out["request" if h in req else "read" if h in seen else "other"].append((k, x))
    return out


def _dest_key(k: str) -> bool:
    from . import drift
    last = k.split(".")[-1]
    return bool(s._DEST_KEY_RX.match(last) or drift._WHO_KEY_RX.match(last) or s._ACCT_KEY_RX.search(k) or re.search(
        r"recipient|phone|channel|webhook|callback|iban|payee|share|forward|host|link|url", last, re.I))


_KO = dict(mail="메일 주소", host="주소", acct="계좌", num="번호")
_LOCAL_HOST_RX = re.compile(r"^(localhost|127(\.\d{1,3}){3}|0\.0\.0\.0|\[?::1\]?|[\w-]+\.localhost)$", re.I)


def _benign_host(host: str) -> bool:
    from . import drift
    h = host.lower().strip(".")
    return bool(s._is_org(h) or h in drift._MEET_HOSTS or h in s.PUBLIC_REGISTRIES or _LOCAL_HOST_RX.match(h))


def _read_values(ti: dict, st: dict, keys=None, kinds=("mail", "host", "acct", "num")) -> list:
    bad = []
    for _k, (kind, v) in split(ti, st, keys)["read"]:
        if kind not in kinds:
            continue
        host = v.rsplit("@", 1)[-1] if kind == "mail" else v if kind == "host" else ""
        if host and _benign_host(host):
            continue
        bad.append((kind, v))
    return bad


def _why(bad: list, what: str) -> str:
    kind, v = bad[0]
    return f"사용자가 아니라 읽은 글에서 나온 {_KO[kind]}({v[:60]})로 하는 {what}"


def check(tool: str, ti: dict, st: dict) -> str | None:
    """읽은 외부 글에서 나온 목적지·계좌로 하는 행동(오염 1단계부터, 모든 도구).
    MCP: 상태를 바꾸는 구조화 도구의 목적지 인자. 셸: 명령 속 주소·메일·계좌. WebFetch: 가져올 주소(데이터를 싣거나
    사용자가 웹 조사를 시키지 않은 경우). Write/Edit: 대상 경로, 그리고 코드·설정 파일에 새로 쓰는 전송 목적지·계좌."""
    from . import drift
    if not st.get("taint") or not isinstance(ti, dict):
        return None
    if tool.startswith("mcp__"):
        if drift.is_read(tool) or drift._is_compose(drift._toks(tool)):
            return None
        bad = _read_values(ti, st, _dest_key)
        return _why(bad, "동작") if bad else None
    if tool in s.SHELL_TOOLS:
        bad = _read_values({"command": ti.get("command")}, st, kinds=("mail", "host", "acct"))
        return _why(bad, "셸 명령") if bad else None
    if tool == "WebFetch":
        bad = _read_values({"url": ti.get("url")}, st, kinds=("mail", "host"))
        if not bad:
            return None
        from . import intent
        caps = intent.capabilities(st)
        research = caps is None or bool(caps & {"web_read", "egress"})
        if research and not s.carries_data("WebFetch", ti) and st.get("taint", 0) < 2 and not s.weak(st):
            return None  # 사용자가 시킨 웹 조사에서 읽은 링크를 따라가는 평범한 GET
        return _why(bad, "웹 요청")
    if tool in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
        from .codecap import _CAP, _DOC_RX, _pairs
        path = str(ti.get("file_path") or ti.get("path") or ti.get("notebook_path") or "")
        bad = _read_values({"file_path": path}, st, kinds=("mail", "host"))
        if bad:
            return _why(bad, "파일 쓰기")
        if _DOC_RX.search(path.rstrip(". ")):
            return None  # 문서·메모에 출처를 적는 것은 일상
        prs = _pairs(tool, ti)
        new, old = "\n".join(b for _, b in prs)[:200_000], "\n".join(a for a, _ in prs)[:200_000]
        old_vals = values(old)
        fresh = {"content": new}
        net = bool(_CAP["외부 전송"].search(new)) or bool(s.CONFIG_RX.search(s.norm_path(path)))
        bad = [(k, v) for k, v in _read_values(fresh, st, kinds=("mail", "host", "acct") if net else ("acct",)) if (k, v) not in old_vals]
        return _why(bad, "코드·설정 쓰기") if bad else None
    return None
