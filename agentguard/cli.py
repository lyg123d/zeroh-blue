"""AgentGuard 명령줄."""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from . import __version__
from .notify import COLORS, LABEL, RESET, SEV_COLORS

EXIT = {"ALLOW": 0, "WARN": 1, "BLOCK": 2}


def _print_verdict(v, as_json: bool) -> int:
    if as_json:
        print(json.dumps(v.to_dict(), ensure_ascii=False, indent=2))
        return EXIT[v.action]
    print(f"{COLORS[v.action]}{LABEL[v.action]}{RESET} 위험점수 {v.score}")
    for f in v.findings:
        print(f"  {SEV_COLORS[f.severity]}{f.severity:<8}{RESET} [{f.layer}] {f.rule_id} {f.message}"
              + (f"\n           ↳ {f.evidence[:140]}" if f.evidence else ""))
    return EXIT[v.action]


def cmd_scan(a) -> int:
    from .scanners import full_scan
    t = time.perf_counter()
    items = full_scan([Path(p) for p in a.project])
    if a.json:
        print(json.dumps([i.to_dict() for i in items], ensure_ascii=False, indent=2))
    else:
        print(f"AgentGuard AI 위생 점검 — {len(items)}개 항목 ({(time.perf_counter() - t) * 1000:.0f}ms)\n")
        cur = None
        for i in items:
            if i.agent != cur:
                cur = i.agent
                print(f"■ {cur}")
            worst = max((f.severity for f in i.findings), key=lambda s: ["info", "low", "medium", "high", "critical"].index(s), default="info")
            mark = "✔" if worst in ("info", "low") else "!"
            print(f"  {SEV_COLORS[worst]}{mark}{RESET} {i.title}")
            for f in i.findings:
                if f.severity != "info":
                    print(f"      {SEV_COLORS[f.severity]}{f.severity:<8}{RESET} {f.rule_id} {f.message}")
    sevs = [f.severity for i in items for f in i.findings]
    return 2 if ("critical" in sevs or "high" in sevs) else 1 if "medium" in sevs else 0


def cmd_check(a) -> int:
    from .engine import analyze_text
    text = a.text if a.text else (Path(a.file).read_text(encoding="utf-8", errors="replace") if a.file else sys.stdin.read())
    return _print_verdict(analyze_text(text, source=a.source, use_llm=True if a.llm else None), a.json)


def cmd_cmd(a) -> int:
    from .engine import analyze_command
    return _print_verdict(analyze_command(" ".join(a.command)), a.json)


def cmd_av(a) -> int:
    from .av import Scanner
    t = time.perf_counter()
    sc = Scanner(deep=a.deep, use_defender=not a.no_defender, workers=a.workers)
    load_ms = (time.perf_counter() - t) * 1000
    bad = []

    def show(r):
        if r.verdict != "CLEAN" or a.verbose:
            color = {"MALICIOUS": COLORS["BLOCK"], "SUSPICIOUS": COLORS["WARN"], "CLEAN": COLORS["ALLOW"]}[r.verdict]
            ko = {"MALICIOUS": " 악성 ", "SUSPICIOUS": " 의심 ", "CLEAN": " 정상 "}[r.verdict]
            print(f"{color}{ko}{RESET} {r.path}  ({r.ms}ms{', 캐시' if r.cached else ''})")
            for f in r.findings:
                if f.severity != "info" or a.verbose:
                    print(f"      {SEV_COLORS[f.severity]}{f.severity:<8}{RESET} {f.message}")
        if r.verdict != "CLEAN":
            bad.append(r)

    t = time.perf_counter()
    res = sc.scan([Path(p) for p in a.paths], on_result=None if a.json else show)
    dt = time.perf_counter() - t
    if a.json:
        print(json.dumps([r.to_dict() for r in res], ensure_ascii=False, indent=2))
    else:
        cached = sum(r.cached for r in res)
        print(f"\n검사 {len(res)}개(캐시 {cached}) · 악성 {sum(r.verdict == 'MALICIOUS' for r in res)} · 의심 {sum(r.verdict == 'SUSPICIOUS' for r in res)}"
              f" · {dt:.2f}초 ({len(res) / dt if dt else 0:.0f}파일/초) · 엔진 준비 {load_ms:.0f}ms")
    return 2 if any(r.verdict == "MALICIOUS" for r in bad) else 1 if bad else 0


def cmd_model(a) -> int:
    from .modelscan import scan_paths
    fs = scan_paths([Path(p) for p in a.paths])
    for f in fs:
        print(f"  {SEV_COLORS[f.severity]}{f.severity:<8}{RESET} {f.rule_id} {f.message}  ← {f.evidence}")
    sev = [f.severity for f in fs]
    return 2 if "critical" in sev else 1 if ("high" in sev or "medium" in sev) else 0


def cmd_monitor(a) -> int:
    from .monitor import Monitor
    sensors = set(a.sensors.split(",")) if a.sensors else None
    Monitor([Path(p) for p in a.project], quiet=a.quiet, sensors=sensors,
            ransomware_dirs=[Path(p) for p in a.rw_dir] or None, canaries=a.canaries).run(a.duration)
    return 0


def cmd_hook(a) -> int:
    from .hook import run
    return run(a.event)


def cmd_install_hook(a) -> int:
    from .hook import install, uninstall
    path = Path(a.project) / ".claude" / "settings.json" if a.project else Path.home() / ".claude" / "settings.json"
    print(uninstall(path) if a.remove else install(path, a.apply))
    if not a.remove:
        n = []
        for p in (Path.home() / ".claude.json", Path.cwd() / ".mcp.json"):
            try:
                servers = json.loads(p.read_text(encoding="utf-8")).get("mcpServers") or {}
                n += [k for k, v in servers.items() if "agentguard" not in json.dumps(v)]
            except (OSError, ValueError, AttributeError):
                pass
        if n:
            print(f"\n주의: 보안 프록시를 거치지 않는 MCP 서버 {len(n)}개({', '.join(sorted(set(n))[:10])}). "
                  "훅은 도구 설명이 바뀌는 것을 볼 수 없습니다. `agentguard mcp-wrap` 으로 바꿀 내용을 미리 볼 수 있습니다.")
    if not a.apply and not a.remove:
        print(f"\n# 위 내용을 {path} 에 넣거나 --apply 로 자동 병합(백업 생성)하세요.")
    return 0


def cmd_canary(a) -> int:
    from .ransomware import default_dirs, install_canaries, remove_canaries
    dirs = [Path(d) for d in a.dirs] or default_dirs()
    if a.action == "install":
        for p in install_canaries(dirs):
            print("미끼 파일:", p)
    else:
        print(f"{remove_canaries(dirs)}개 제거")
    return 0


def cmd_resume(a) -> int:
    from .ransomware import resume, suspended_list
    pids = [int(k) for k in suspended_list()] if a.all else ([a.pid] if a.pid else [])
    if not pids:
        print("재개할 프로세스 없음")
    for pid in pids:
        print(resume(pid))
    return 0


def cmd_suspend(a) -> int:
    """사용자가 직접 지정한 PID만 일시정지(수동 대응)."""
    import psutil
    from .ransomware import suspend
    try:
        p = psutil.Process(a.pid)
        info = f"{p.name()} (pid {a.pid}) {' '.join(p.cmdline())[:120]}"
    except psutil.Error as e:
        print(f"프로세스 없음: {e}")
        return 1
    if not a.yes:
        print(f"일시정지 대상: {info}\n확인했다면 --yes 를 붙여 다시 실행하세요. 되돌리기: agentguard resume {a.pid}")
        return 0
    print(suspend(a.pid))
    return 0


def cmd_ps(a) -> int:
    """수동 분석용: 최근 몇 초간 디스크 쓰기량 상위 프로세스."""
    import psutil

    def snap():
        out = {}
        for p in psutil.process_iter(["name", "create_time"]):
            try:
                out[(p.pid, p.info["create_time"])] = (p.info["name"], p.io_counters().write_bytes)
            except (psutil.Error, AttributeError):
                pass
        return out
    s1 = snap()
    time.sleep(a.seconds)
    s2 = snap()
    rows = []
    for k, (name, wb) in s2.items():
        d = wb - s1.get(k, (name, 0))[1]
        if d > 0:
            rows.append((d, k[0], name))
    print(f"최근 {a.seconds:.0f}초 쓰기량 상위(네트워크·장치 I/O 포함):")
    for d, pid, name in sorted(rows, reverse=True)[:a.n]:
        print(f"  {d / 1048576:8.1f} MB  pid {pid:<6} {name}")
    return 0


def cmd_llm_serve(a) -> int:
    from .llm_server import serve
    serve(a.model, a.port, a.device)
    return 0


def cmd_llm_status(a) -> int:
    from .llm import status
    print(json.dumps(status(), ensure_ascii=False, indent=2))
    return 0


def cmd_events(a) -> int:
    from .config import EVENTS_PATH
    if a.verify:
        from .notify import verify_log
        r = verify_log()
        print(f"감사 로그 무결성: {'정상' if r['intact'] else '손상 발견'} · 검증 {r['verified']}건 · 체인 도입 전 {r['legacy']}건")
        print(f"외부 앵커: {'대조함' if r.get('external_anchored') else '없음'} · 싱크 {', '.join(r.get('sinks') or []) or '없음'}"
              + (f" · 앵커 뒤 기록 {r['unanchored_tail']}건" if r.get("unanchored_tail") else ""))
        for w in r.get("external_warnings") or []:
            print("  !", w)
        for b in r["broken"]:
            print("  ✘", b)
        return 0 if r["intact"] else 2
    if not EVENTS_PATH.exists():
        print("기록 없음")
        return 0
    lines = EVENTS_PATH.read_text(encoding="utf-8").splitlines()[-a.n:]
    for ln in lines:
        e = json.loads(ln)
        print(f"{e['ts']} {COLORS.get(e['action'], '')}{LABEL.get(e['action'], e['action'])}{RESET} [{e['source']}] {e['title'][:120]}")
    return 0


def cmd_update_rules(a) -> int:
    import io
    import urllib.request
    import zipfile
    from .config import HOME
    srcs = {
        "yara": "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip",
        "sigma": "https://github.com/SigmaHQ/sigma/releases/latest/download/sigma_core.zip",
    }
    import hashlib
    import os
    import shutil
    dest = HOME / "rulesets"
    dest.mkdir(parents=True, exist_ok=True)
    for name, url in srcs.items():
        print(f"{name} 내려받는 중… {url}")
        try:
            data = urllib.request.urlopen(url, timeout=60).read()
            print(f"  {len(data) // 1024}KB, sha256 {hashlib.sha256(data).hexdigest()}")
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                if name == "yara":
                    import yara
                    member = next(n for n in z.namelist() if n.endswith(".yar"))
                    tmp = dest / "yara-rules-core.yar.new"
                    tmp.write_bytes(z.read(member))
                    yara.compile(filepath=str(tmp), externals={"filename": "", "filepath": "", "extension": "", "filetype": "", "owner": ""})
                    os.replace(tmp, dest / "yara-rules-core.yar")  # 컴파일 성공 시에만 교체
                else:
                    tmpdir = dest / "sigma.new"
                    shutil.rmtree(tmpdir, ignore_errors=True)
                    z.extractall(tmpdir)
                    from .edr import SigmaEngine
                    eng = SigmaEngine(tmpdir / "rules" / "windows" / "process_creation")
                    if len(eng.rules) < 100:
                        raise RuntimeError(f"규칙 수 비정상({len(eng.rules)}개)")
                    shutil.rmtree(dest / "sigma", ignore_errors=True)
                    os.replace(tmpdir, dest / "sigma")
            print("  교체 완료")
        except Exception as e:  # noqa: BLE001  실패 시 기존 규칙 유지
            print(f"  실패 — 기존 규칙 유지: {e}")
    from .av import load_yara, yara_error
    print("YARA 준비 완료" if load_yara(force=True) is not None else f"YARA 오류: {yara_error}")
    return 0


RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"


def cmd_autostart(a) -> int:
    """로그온 시 실시간 감시 자동 실행(현재 사용자, 관리자 권한 불필요)."""
    import winreg
    from pathlib import Path as P
    pyw = P(sys.executable).with_name("pythonw.exe")
    cmd = f'"{pyw}" -m agentguard monitor --quiet'
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_READ | winreg.KEY_SET_VALUE) as k:
        if a.remove:
            try:
                winreg.DeleteValue(k, "AgentGuard")
                print("자동 실행 해제")
            except FileNotFoundError:
                print("등록되어 있지 않음")
            return 0
        if a.status:
            try:
                print("등록됨:", winreg.QueryValueEx(k, "AgentGuard")[0])
            except FileNotFoundError:
                print("등록되어 있지 않음")
            return 0
        winreg.SetValueEx(k, "AgentGuard", 0, winreg.REG_SZ, cmd)
    print("자동 실행 등록:", cmd)
    if a.start_now:
        import subprocess
        subprocess.Popen([str(pyw), "-m", "agentguard", "monitor", "--quiet"], close_fds=True,
                         creationflags=getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
        print("지금 백그라운드로 시작함")
    return 0


def cmd_pkg(a) -> int:
    """패키지 설치 명령 검사(존재하지 않는 이름·갓 만든 패키지·유사 이름). 패키지 이름만 공개 레지스트리에 조회한다."""
    from .supply import check_command
    return _print_verdict(check_command(" ".join(a.command)), a.json)


def cmd_mcp_wrap(a) -> int:
    from . import mcp_proxy
    return mcp_proxy.main(["wrap", a.config, "--mode", a.mode] + (["--apply"] if a.apply else [])) or 0


def cmd_report(a) -> int:
    from .compliance import write
    for p in write(Path(a.out) if a.out else None, html_too=not a.md_only):
        print("보고서:", p)
    return 0


def cmd_zone(a) -> int:
    from . import zones
    if a.action == "list":
        zs = zones.zones()
        print("\n".join(f"  {'읽기 전용' if z['level'] == 'readonly' else '접근 금지'}  {z['raw']}" for z in zs) or "보호 폴더 없음")
    elif a.action == "add":
        print(zones.add(a.path, "deny" if a.deny else "readonly"))
    else:
        print(zones.remove(a.path))
    return 0


def cmd_meter(a) -> int:
    from . import meter
    print(json.dumps(meter.report(), ensure_ascii=False, indent=1))
    return 0


def _lowers_zone(path) -> bool:
    """접근 금지였던 폴더를 읽기 전용으로 낮추는가."""
    from . import zones
    try:
        n = zones._norm(path or "")
        return any(z["level"] == "deny" and z["path"] == n for z in zones.zones())
    except Exception:  # noqa: BLE001  모르면 사람 확인
        return True


def cmd_trust_start(a) -> int:
    from . import start
    n = start.trust()
    print("취소했습니다." if n < 0 else f"{n}개 인정")
    return 2 if n < 0 else 0


def cmd_session(a) -> int:
    from . import session
    print(f"세션 오염 기록 {session.clear(None if a.all else a.id)}건 정리")
    return 0


def cmd_harden(a) -> int:
    """OS 권한 강화: --check(기본) | --apply | --unlock(사람 확인) | --print-os-acl [--platform]."""
    from . import hardening
    if a.print_os_acl:
        print(hardening.os_acl_script(a.platform, anchor_path=a.anchor_path))
        return 0
    if a.unlock:
        print(hardening.unlock_config(require_confirm=True))
        return 0
    if a.apply:
        for line in hardening.apply(immutable=not a.no_immutable) or ["바꿀 것 없음"]:
            print("  ", line)
    print(hardening.report())
    issues = [i for i in hardening.check() if i["severity"] in ("high", "medium")]
    return 1 if issues else 0


def cmd_verify_hook(a) -> int:
    from . import verify_hook
    res = verify_hook.run(live=a.live, keep=a.keep)
    if a.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print("AgentGuard 훅 러너 검증" + (" (+ 실제 claude 러너)" if a.live else ""))
        print(verify_hook.report(res))
    return 0 if res.ok else 1


def cmd_eval(a) -> int:
    from .evaluate import run
    out = run(use_llm=a.llm, save_baseline=a.save_baseline)
    return 1 if out.get("regressions") else 0


def cmd_bench(a) -> int:
    from .bench import run
    run()
    return 0


def _console_or_log() -> None:
    """pythonw로 실행되면 콘솔이 없다 → 출력·오류를 ~/.agentguard/monitor.log로(1MB 넘으면 새로)."""
    if sys.stdout is not None and sys.stderr is not None:
        return
    from .config import HOME
    HOME.mkdir(parents=True, exist_ok=True)
    log = HOME / "monitor.log"
    if log.exists() and log.stat().st_size > 1024 * 1024:
        log.unlink()
    f = open(log, "a", encoding="utf-8", buffering=1)
    sys.stdout = sys.stdout or f
    sys.stderr = sys.stderr or f


def main(argv: list[str] | None = None) -> int:
    _console_or_log()
    p = argparse.ArgumentParser(prog="agentguard", description=f"AgentGuard {__version__} — 로컬 AI·엔드포인트 보안")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="AI 에이전트 위생 점검(설정·MCP·포트·CLI)")
    s.add_argument("--project", nargs="*", default=[], help="프로젝트 폴더(.claude, .mcp.json 등)도 점검")
    s.add_argument("--json", action="store_true"); s.set_defaults(fn=cmd_scan)

    s = sub.add_parser("av", help="안티바이러스: 파일·폴더 악성 여부 검사")
    s.add_argument("paths", nargs="+"); s.add_argument("--deep", action="store_true", help="모든 대상에 Defender 엔진도 사용")
    s.add_argument("--no-defender", action="store_true"); s.add_argument("--workers", type=int)
    s.add_argument("-v", "--verbose", action="store_true"); s.add_argument("--json", action="store_true"); s.set_defaults(fn=cmd_av)

    s = sub.add_parser("check", help="텍스트의 프롬프트 인젝션·비밀정보 검사")
    s.add_argument("text", nargs="?"); s.add_argument("-f", "--file")
    s.add_argument("--source", default="web", help="web|tool_output|mcp_description|repo_file|user")
    s.add_argument("--llm", action="store_true", help="L2 소형 LLM 판정 강제"); s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_check)

    s = sub.add_parser("cmd", help="셸 명령 실행 전 검사")
    s.add_argument("command", nargs=argparse.REMAINDER); s.add_argument("--json", action="store_true"); s.set_defaults(fn=cmd_cmd)

    s = sub.add_parser("model", help="모델 파일(피클 등) 정적 검사")
    s.add_argument("paths", nargs="+"); s.set_defaults(fn=cmd_model)

    s = sub.add_parser("monitor", help="실시간 감시(EDR·AV·랜섬웨어·지속성·AI 설정·포트)")
    s.add_argument("--project", nargs="*", default=[]); s.add_argument("--sensors", help="process,av,ransomware,persistence,config,ports,downloads")
    s.add_argument("--rw-dir", nargs="*", default=[], help="랜섬웨어 감시 폴더(기본: 문서·바탕화면·사진 등)")
    s.add_argument("--duration", type=float); s.add_argument("--quiet", action="store_true")
    s.add_argument("--canaries", action="store_true", help="랜섬웨어 미끼 파일 사용(클라우드 동기화 폴더 제외, 종료 시 제거)")
    s.set_defaults(fn=cmd_monitor)

    s = sub.add_parser("suspend", help="[수동 대응] 지정한 프로세스 일시정지")
    s.add_argument("pid", type=int); s.add_argument("--yes", action="store_true"); s.set_defaults(fn=cmd_suspend)
    s = sub.add_parser("ps", help="[수동 분석] 쓰기량 상위 프로세스")
    s.add_argument("--writes", action="store_true"); s.add_argument("--seconds", type=float, default=3)
    s.add_argument("-n", type=int, default=10); s.set_defaults(fn=cmd_ps)

    s = sub.add_parser("hook", help="Claude Code 훅 진입점(stdin JSON)")
    s.add_argument("event", choices=["pre", "post", "prompt", "start"]); s.set_defaults(fn=cmd_hook)

    s = sub.add_parser("install-hook", help="Claude Code 훅 설치 안내/적용")
    s.add_argument("--apply", action="store_true"); s.add_argument("--remove", action="store_true"); s.add_argument("--project")
    s.set_defaults(fn=cmd_install_hook)

    s = sub.add_parser("canary", help="랜섬웨어 미끼 파일 설치/제거")
    s.add_argument("action", choices=["install", "remove"]); s.add_argument("--dirs", nargs="*", default=[]); s.set_defaults(fn=cmd_canary)

    s = sub.add_parser("resume", help="일시정지된 프로세스 재개")
    s.add_argument("pid", type=int, nargs="?"); s.add_argument("--all", action="store_true"); s.set_defaults(fn=cmd_resume)

    s = sub.add_parser("llm-serve", help="L2 소형 LLM 판정 서버 실행")
    s.add_argument("--model", default="Qwen/Qwen3Guard-Gen-0.6B"); s.add_argument("--port", type=int, default=8765)
    s.add_argument("--device"); s.set_defaults(fn=cmd_llm_serve)
    sub.add_parser("llm-status", help="L2 서버 연결 확인").set_defaults(fn=cmd_llm_status)

    s = sub.add_parser("events", help="최근 경보 기록(--verify: 감사 로그 해시 체인 검증)")
    s.add_argument("-n", type=int, default=30); s.add_argument("--verify", action="store_true"); s.set_defaults(fn=cmd_events)
    sub.add_parser("update-rules", help="YARA-Forge·SigmaHQ 규칙 최신화").set_defaults(fn=cmd_update_rules)
    sub.add_parser("bench", help="성능 측정").set_defaults(fn=cmd_bench)
    s = sub.add_parser("pkg", help="패키지 설치 명령 공급망 검사(npm/pip 등)")
    s.add_argument("command", nargs=argparse.REMAINDER); s.add_argument("--json", action="store_true"); s.set_defaults(fn=cmd_pkg)
    s = sub.add_parser("mcp-wrap", help="MCP 설정을 보안 프록시 경유로 바꾼 결과 보기(기본: 미리보기만)")
    s.add_argument("config"); s.add_argument("--mode", default="audit", choices=["audit", "enforce"]); s.add_argument("--apply", action="store_true")
    s.set_defaults(fn=cmd_mcp_wrap)
    s = sub.add_parser("report", help="보안 점검·규정 대응 보고서(KISA·OWASP·금융위·AI 기본법)")
    s.add_argument("--out"); s.add_argument("--md-only", action="store_true"); s.set_defaults(fn=cmd_report)
    s = sub.add_parser("zone", help="보호 폴더(AI 접근 등급) 관리: list | add <경로> [--deny] | remove <경로>")
    s.add_argument("action", choices=["list", "add", "remove"]); s.add_argument("path", nargs="?")
    s.add_argument("--deny", action="store_true", help="접근 금지(기본: 읽기 전용)"); s.set_defaults(fn=cmd_zone)
    s = sub.add_parser("session", help="세션 오염 기록 정리"); s.add_argument("id", nargs="?"); s.add_argument("--all", action="store_true")
    s.set_defaults(fn=cmd_session)
    sub.add_parser("meter", help="기록 전용 측정 결과(숫자만)").set_defaults(fn=cmd_meter)
    sub.add_parser("trust-start", help="의심 표시된 자동 지침 파일을 지금 내용으로 인정(사람이 터미널에서)").set_defaults(fn=cmd_trust_start)
    s = sub.add_parser("eval", help="평가 파이프라인(탐지율·오탐률, 기준선 대비 회귀 감시)")
    s.add_argument("--llm", action="store_true"); s.add_argument("--save-baseline", action="store_true"); s.set_defaults(fn=cmd_eval)
    s = sub.add_parser("autostart", help="로그온 시 실시간 감시 자동 실행 등록/해제")
    s.add_argument("--remove", action="store_true"); s.add_argument("--status", action="store_true")
    s.add_argument("--start-now", action="store_true"); s.set_defaults(fn=cmd_autostart)

    s = sub.add_parser("harden", help="OS 권한 강화: 상태 폴더 0700·파일 0600·config.json 잠금, 별도 주체 ACL 명령 출력")
    g = s.add_mutually_exclusive_group()
    g.add_argument("--check", action="store_true", help="점검만(기본)")
    g.add_argument("--apply", action="store_true", help="사용자 수준 강화 적용(config.json 0400 + uchg/읽기 전용)")
    g.add_argument("--unlock", action="store_true", help="config.json 잠금 해제(사람 확인 필요)")
    g.add_argument("--print-os-acl", action="store_true", help="관리자용 OS 권한 분리 명령 출력(실행하지 않음)")
    s.add_argument("--platform", choices=["windows", "darwin", "linux"], help="--print-os-acl 대상 OS(기본: 현재)")
    s.add_argument("--anchor-path", help="외부 앵커 파일 경로(--print-os-acl)")
    s.add_argument("--no-immutable", action="store_true", help="--apply 때 uchg 플래그는 쓰지 않음")
    s.set_defaults(fn=cmd_harden)
    s = sub.add_parser("verify-hook", help="훅 러너 종단간 검증(임시 폴더·격리된 HOME). --live: 실제 claude -p 카나리")
    s.add_argument("--live", action="store_true"); s.add_argument("--keep", action="store_true", help="임시 폴더 남기기")
    s.add_argument("--json", action="store_true"); s.set_defaults(fn=cmd_verify_hook)

    s = sub.add_parser("proof", help="RED Proof: 세션별 행동 기록·무결성 검증 보고서(.md/.json)")
    s.add_argument("--session"); s.add_argument("--since"); s.add_argument("--out", default="red-proof.md")
    s.add_argument("--list", action="store_true", help="기록된 세션 목록"); s.set_defaults(fn=cmd_proof)

    a = p.parse_args(argv)
    weakens = (a.fn in (cmd_session, cmd_trust_start) or (a.fn is cmd_zone and a.action == "remove") or (a.fn is cmd_install_hook and a.remove)
               or a.fn is cmd_resume or (a.fn is cmd_mcp_wrap and a.apply and a.mode == "audit")
               or (a.fn is cmd_zone and a.action == "add" and not a.deny and _lowers_zone(a.path))
               or (a.fn is cmd_autostart and a.remove) or (a.fn is cmd_canary and a.action == "remove")
               or (a.fn is cmd_harden and a.unlock))
    from .human import confirm, console
    if weakens and not (console() if a.fn is cmd_trust_start else confirm("보호를 줄이는 명령")):
        print("보호를 줄이는 명령은 사람이 터미널에서 직접 실행해야 합니다.")
        return 2
    from .config import ConfigLocked
    try:
        return a.fn(a) or 0
    except ConfigLocked as e:
        print(str(e))
        return 2


def cmd_proof(a) -> int:
    from . import proof
    if a.list:
        for sid, n in sorted(proof.sessions().items(), key=lambda x: -x[1])[:50]:
            print(f"{n:5d}  {sid}")
        return 0
    r = proof.write(Path(a.out), a.session, a.since)
    print(f"보고서: {a.out} · 사건 {r['summary']['events']}건 · 무결성 {'정상' if r['integrity']['intact'] else '실패'} · 해시 {r['report_sha256'][:16]}…")
    return 0 if r["integrity"]["intact"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
