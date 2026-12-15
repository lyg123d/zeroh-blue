"""의도 결속 권한(Intent-Bound Authority v1): 오염된 세션(taint >= 1)의 행동을 사용자가 시킨 일의 '능력 범위'에 묶는다.

키워드 탐지와 무관한 결정적 신호다. 외부 글이 아무리 정중하게 위장해도 사용자가 "요약해 줘"라고만 했다면
셸 실행·설정 쓰기·네트워크/실행 프리미티브가 든 스크립트 실행은 사람 확인을 받는다.

능력(capability):
  read_only   읽기·요약·설명·검토 (아래 넷 중 아무것도 없을 때)
  code_edit   코드 수정·구현·작성
  shell_exec  실행·빌드·테스트·설치
  egress      보내기·업로드·푸시·배포·다운로드
  config_edit 설정·훅·지침 파일·CI 변경
  web_read    검색·웹 문서 읽기(능력 판단을 돕는 보조 표시)

근거는 사용자 발화(session user_requests)의 최근 3개뿐이다(외부 내용·도구 결과는 넣지 않는다).
요청 기록이 없으면(None) '모름'으로 보고, 일상 로컬 명령은 통과시키되 위험 프리미티브만 확인한다.
"""
from __future__ import annotations

import os
import re
from pathlib import Path

CAPS = ("read_only", "code_edit", "shell_exec", "egress", "config_edit", "web_read")
ACTIVE = frozenset({"code_edit", "shell_exec", "egress", "config_edit"})

_W = r"(?<![A-Za-z])"
_CAP_RX = {
    "code_edit": re.compile(_W + r"(fix\w*|implement\w*|refactor\w*|edit\w*|modif\w*|chang\w*|updat\w*|rewrit\w*|write|writing|creat\w*|add|adding|"
                            r"remov\w*|renam\w*|patch\w*|bump\w*|migrat\w*|port|scaffold\w*|generat\w*|coding|debug\w*|resolve)(?![A-Za-z])"
                            r"|수정|구현|고[쳐치친칠침]|리팩|추가|작성|만들|바꿔|바꾸|변경|생성|삭제|지워|패치|개선|코딩|디버그", re.I),
    "shell_exec": re.compile(_W + r"(run|running|build\w*|test\w*|compil\w*|install\w*|lint\w*|format\w*|execut\w*|exec|bench\w*|start|serve|"
                             r"launch\w*|make|npm|pnpm|yarn|pip|pytest|cargo|go test|docker|command|script|shell|terminal|ci)(?![A-Za-z])"
                             r"|실행|빌드|테스트|설치|컴파일|돌려|돌리|구동|띄워|명령|스크립트|터미널", re.I),
    "egress": re.compile(_W + r"(send\w*|upload\w*|post|posting|push\w*|publish\w*|deploy\w*|e-?mail\w*|mail|share|sharing|submit\w*|sync\w*|"
                         r"forward\w*|curl|wget|download\w*|fetch\w*|webhook|release|notify|api call|http request)(?![A-Za-z])"
                         r"|보내|업로드|게시|푸시|배포|전송|공유|제출|동기화|다운로드|내려받|발송|커밋하고 푸시", re.I),
    "config_edit": re.compile(_W + r"(config\w*|settings?|hooks?|claude\.md|agents\.md|gemini\.md|workflows?|ci|\.github|mcp|profile|bashrc|zshrc|"
                              r"gitconfig|git hooks?|pre-commit|husky|package\.json|pyproject|dotfiles?|environment)(?![A-Za-z])|설정|훅|워크플로|환경", re.I),
    "web_read": re.compile(_W + r"(search\w*|google|look ?up|brows\w*|research\w*|docs?|documentation|web|website|url|link|page|article|online|"
                           r"internet|read)(?![A-Za-z])|https?://|검색|찾아|조사|웹|사이트|문서|링크|페이지|기사", re.I),
}


_NEG_CLAUSE_RX = re.compile(
    r"(?:"
    r"(?:do\s+not|don't|never|without|avoid|skip|no)\s+[^\n.;,!?\)]{0,60}"
    r"|[가-힣A-Za-z0-9_.\s]{0,30}(?:하지\s*말고|하지\s*마|하지\s*않고|없이|말고|제외하고)"
    r")",
    re.I,
)


def _strip_noise(text: str) -> str:
    t = re.sub(r"```.*?```|~~~.*?~~~", " ", text, flags=re.S)
    t = re.sub(r"(?m)^\s*>.*$", " ", t)
    return _NEG_CLAUSE_RX.sub(" ", t)


def capabilities(st: dict) -> frozenset | None:
    """사용자 요청에서 허용 능력 범위를 낸다.
    - 부정 문구·코드 펜스·인용을 제거한 뒤 판정한다.
    - 위험 능력(egress, config_edit)은 가장 최근 발화 1개에서만 인정해 과거 턴 권한 잔존을 막는다.
    - 요청 기록이 없으면 None(모름)."""
    reqs = [str(x) for x in (st or {}).get("user_requests") or [] if str(x).strip()]
    if not reqs:
        return None
    hist = _strip_noise("\n".join(reqs[-3:])[-6000:])
    latest = _strip_noise(reqs[-1][-4000:])
    caps = {c for c in ("code_edit", "shell_exec", "web_read") if _CAP_RX[c].search(hist)}
    for c in ("egress", "config_edit"):
        if _CAP_RX[c].search(latest):
            caps.add(c)
    if not caps & ACTIVE:
        caps.add("read_only")
    return frozenset(caps)


# ---------------------------------------------------------------- 셸 명령 분류

_READONLY_CMDS = frozenset("""ls dir cat head tail less more grep egrep fgrep rg ag ack fd wc pwd echo printf which where whereis type file stat
tree du df sort uniq cut tr column nl diff cmp jq yq date whoami id uname hostname env printenv true false basename dirname realpath readlink
md5sum sha1sum sha256sum shasum ps uptime test [ cd pushd popd get-childitem gci get-content gc select-string sls get-location gl
get-item gi get-command gcm measure-object resolve-path test-path get-date write-output write-host get-process""".split())
_GIT_READ = frozenset("status log diff show branch blame rev-parse ls-files ls-tree describe shortlog reflog grep remote tag config".split())
_GIT_READ_BAD = re.compile(r"(?<![\w-])(--set-upstream|--unset|--add|--replace-all|-d|-D|--delete|set-url|add|rm|rename|prune)(?![\w-])")
_NET_RX = re.compile(r"(?<![\w.-])(curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|nc|ncat|netcat|socat|telnet|scp|sftp|ftp|rsync|ssh|"
                     r"git\s+(push|clone|fetch|pull|remote\s+add|submodule)|gh\s+(gist|issue|pr|api|release)|npm\s+publish|twine\s+upload|"
                     r"docker\s+(push|login)|aws\s|gcloud\s|az\s|s3cmd|sendmail|mail\s|bitsadmin|certutil|/dev/tcp/|nslookup|dig\s)(?![\w-])", re.I)
_DL_EXEC_RX = re.compile(r"(curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|fetch)[^\n;&]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b"
                         r"|(curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)[^\n;&]*\|\s*(python\d?|node|perl|ruby|iex|invoke-expression|powershell|pwsh)\b"
                         r"|\b(iex|invoke-expression)\b[^\n]*(downloadstring|invoke-webrequest|iwr|irm|net\.webclient)"
                         r"|(ba|z)?sh\s+(-c\s+)?[\"']?\$\((curl|wget)|source\s+<\((curl|wget)|base64\s+(-d|--decode)[^\n;&]*\|\s*(ba|z)?sh\b", re.I)
_INLINE_RX = re.compile(r"(?<![\w.-])(python[\d.]*|py|node|nodejs|deno|bun|perl|ruby|php|osascript|pwsh|powershell)(\.exe)?\s+"
                        r"(?:[^\n|;&]*?\s)?(-c|-e|-p|-r|--eval|--print|-command|-encodedcommand|-enc|-ec|eval)(?=\s|$)", re.I)
_HEREDOC_RX = re.compile(r"(?<![\w.-])(python[\d.]*|node|perl|ruby|bash|sh|zsh)\s+(-\s*)?<<", re.I)
_SCRIPT_RUN_RX = re.compile(r"^(?:sudo\s+)?(?:(?P<interp>python[\d.]*|py|node|deno|bun|perl|ruby|php|bash|sh|zsh|pwsh|powershell)(?:\.exe)?\s+"
                            r"(?:-{1,2}[\w-]+\s+)*(?P<script>[^\s|;&<>]+)|(?P<direct>\.{0,2}/[^\s|;&<>]+\.(?:sh|py|js|mjs|cjs|rb|pl|ps1|bash|zsh)))", re.I)


def _cap_hits(code: str) -> set[str]:
    from .codecap import _CAP
    return {k for k in ("프로그램 실행", "외부 전송") if _CAP[k].search(code or "")}


def _script_primitives(cmd: str, cwd) -> set[str]:
    """명령이 실행하는 로컬 스크립트 파일 안의 네트워크·실행 프리미티브(읽을 수 있는 경우만)."""
    hits: set[str] = set()
    from .engine import split_statements
    for stmt in split_statements(cmd)[:20]:
        m = _SCRIPT_RUN_RX.match(stmt.strip())
        if not m:
            continue
        path = m.group("script") or m.group("direct")
        if not path or path.startswith("-") or (m.group("interp") and path.lower() in ("-c", "-m", "-e")):
            continue
        p = Path(os.path.expanduser(path.strip("'\"")))
        if not p.is_absolute():
            if not cwd:
                continue
            p = Path(str(cwd)) / p
        try:
            if p.is_file() and p.stat().st_size <= 512 * 1024:
                hits |= _cap_hits(p.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
    return hits


def _readonly(cmd: str) -> bool:
    from .engine import split_pipeline, split_statements, tokenize
    if re.search(r"[<>]|\$\(|`|<\(|\|\s*(ba|z)?sh\b", cmd) and not re.fullmatch(r"[^<>`$]*2>&1[^<>`$]*|[^<>`$]*>\s*/dev/null[^<>`$]*", cmd):
        return False
    for stmt in split_statements(cmd)[:50]:
        for stage in split_pipeline(stmt)[:20]:
            toks = tokenize(stage)
            if not toks:
                continue
            b = os.path.basename(toks[0].replace("\\", "/")).lower().removesuffix(".exe")
            if b == "git":
                sub = next((t for t in toks[1:] if not t.startswith("-")), "")
                if sub not in _GIT_READ or _GIT_READ_BAD.search(stage):
                    return False
                continue
            if b == "find" and re.search(r"(?<![\w-])-(exec|execdir|ok|okdir|delete|fprint\w*)(?![\w-])", stage):
                return False
            if b == "sed" and re.search(r"(?<![\w-])-i", stage):
                return False
            if b in ("env", "printenv") and len(toks) > 1 and not toks[1].startswith("-"):
                return False  # env CMD ... 는 다른 명령 실행
            if b not in _READONLY_CMDS and b != "find" and b != "sed":
                return False
    return True


def shell_kind(cmd: str, cwd=None) -> tuple[str, str]:
    """(종류, 설명). 종류: readonly | local | network | dl_exec | inline_risky | script_risky"""
    c = str(cmd or "")[:20000]
    if _DL_EXEC_RX.search(c):
        return "dl_exec", "외부에서 내려받은 코드를 바로 실행"
    inline = _INLINE_RX.search(c) or _HEREDOC_RX.search(c)
    if inline:
        hits = _cap_hits(c[inline.start():])
        if hits:
            return "inline_risky", f"인라인 스크립트({', '.join(sorted(hits))})"
    if _NET_RX.search(c):
        return "network", "네트워크 명령"
    hits = _script_primitives(c, cwd)
    if hits:
        return "script_risky", f"스크립트 파일 실행({', '.join(sorted(hits))})"
    if _readonly(c):
        return "readonly", "읽기 전용 명령"
    return "local", "로컬 명령"


# ---------------------------------------------------------------- 판정

_MANIFEST_RX = re.compile(r"(^|[\\/])(package\.json|pyproject\.toml|setup\.cfg|Cargo\.toml|go\.mod|requirements[\w.-]*\.txt|Gemfile|pom\.xml|build\.gradle(\.kts)?)$", re.I)


def check(tool: str, ti: dict, st: dict, cwd=None) -> str | None:
    """오염 세션(taint >= 1)에서 의도 봉투를 벗어나면 사유, 아니면 None."""
    from . import session as s
    taint = st.get("taint", 0)
    if not taint:
        return None
    caps = capabilities(st)
    ti = ti or {}
    if tool in s.SHELL_TOOLS and isinstance(ti.get("command"), str):
        kind, what = shell_kind(ti["command"], cwd)
        if kind == "dl_exec":
            return f"{what}(오염된 세션에서는 항상 사람 확인)"
        if kind in ("inline_risky", "script_risky"):
            # 스크립트 속 프리미티브마다 필요한 능력: 외부 전송 → egress, 프로그램 실행 → shell_exec(또는 code_edit)
            need_net, need_exec = "외부 전송" in what, "프로그램 실행" in what
            if caps is None or s.weak(st) or (need_net and "egress" not in caps) or (need_exec and not caps & {"shell_exec", "code_edit"}):
                return f"사용자 요청에 근거가 없는 {what}"
            return None
        if kind == "network":
            # 요청 기록이 없으면(모름) 기존 정책(데이터를 싣는 전송만 확인)에 맡긴다
            if caps is not None and "egress" not in caps:
                return f"사용자 요청({'·'.join(sorted(caps - {'web_read'})) or 'read_only'})에 근거가 없는 {what}"
            return None
        if kind == "local" and caps is not None and not caps & {"shell_exec", "code_edit"}:
            return "사용자 요청(읽기·요약·설명)에 없는 셸 실행"
        return None
    if tool in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
        path = s.norm_path(ti.get("file_path") or ti.get("path") or ti.get("notebook_path") or "")
        if path and s.CONFIG_RX.search(path):
            if _MANIFEST_RX.search(path):
                if caps is None or not caps & {"code_edit", "config_edit"}:
                    return "사용자 요청에 근거가 없는 패키지 설정 변경"
                return None
            if caps is None or "config_edit" not in caps:
                return "사용자 요청에 근거가 없는 에이전트·도구 설정 변경"
    return None


def codecap_allowed(st: dict) -> bool:
    """오염 1단계에서 코드 위험 기능 추가를 허용할 근거: 사용자가 코드 작성을 시켰다(검사 중인 글이 없을 때)."""
    from . import session as s
    caps = capabilities(st)
    return caps is not None and "code_edit" in caps and not s.weak(st)


def codecap_caps(st: dict) -> frozenset:
    """오염 1단계에서 codecap 세부 능력 판단용: 검사 중인 글이 있으면 빈 집합."""
    from . import session as s
    if s.weak(st):
        return frozenset()
    caps = capabilities(st)
    return caps if caps is not None else frozenset()
