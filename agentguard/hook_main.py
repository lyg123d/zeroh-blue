"""훅 실행 입구. 작업 폴더(cwd)의 코드를 불러오지 않도록 파일 경로로 직접 실행한다(셸 없이 command + args).

  python <pkg>/agentguard/hook_main.py pre|post|prompt|start            Claude Code
  python <pkg>/agentguard/hook_main.py adapter <agent> <event>           Cursor·Gemini·Codex·Copilot 어댑터

악성 저장소에서 훅이 실행돼도 그 폴더의 json.py·agentguard/ 같은 같은 이름 모듈이 불리지 않게
sys.path에서 '', '.', 상대 경로(작업 폴더 기준으로 풀리는 항목)를 지운다.
"""
import os  # 시작 때 이미 불린 모듈(sys.modules) — 경로 탐색 없음
import sys

_here = __file__.replace("\\", "/").rsplit("/", 1)[0]
# sys.path[0]은 이 파일의 폴더(패키지 안)다. 패키지의 부모로 바꿔 모듈 이름이 표준 라이브러리를 가리지 않게 한다.
sys.path[0] = _here.rsplit("/", 1)[0]


def _absolute(p: str) -> bool:
    return p.startswith("/") or (len(p) > 2 and p[1] == ":" and p[2] in "\\/") or p.startswith(("\\\\", "//"))


def _relative_env_paths() -> set:
    """PYTHONPATH의 상대 항목(작업 폴더 기준으로 풀린 것). site가 시작 때 절대 경로로 바꿔 두므로 같은 방식으로 풀어 비교한다."""
    out = set()
    for e in (os.environ.get("PYTHONPATH") or "").split(os.pathsep):
        if e and not _absolute(e):
            try:
                out.add(os.path.normcase(os.path.abspath(e)))
            except (OSError, ValueError):
                pass
    return out


_rel = _relative_env_paths()
sys.path[:] = [sys.path[0]] + [p for p in sys.path[1:] if p not in ("", ".") and _absolute(p)
                               and os.path.normcase(p) not in _rel]

ADAPTERS = ("cursor", "gemini", "codex", "copilot")


def main(argv: list) -> int:
    if argv and argv[0] == "adapter":
        if len(argv) < 3 or argv[1] not in ADAPTERS:
            sys.stderr.write("usage: hook_main.py adapter {%s} <event>\n" % "|".join(ADAPTERS))
            return 1  # 대부분의 에이전트에서 '막지 않는 오류'
        import importlib
        mod = importlib.import_module("agentguard.adapters." + argv[1])
        return mod.run(argv[2])
    from agentguard.hook import run
    return run(argv[0] if argv else "")


if __name__ == "__main__":
    if hasattr(os, "umask"):
        os.umask(0o077)
    sys.exit(main(sys.argv[1:]))
