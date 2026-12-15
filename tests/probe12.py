import sys
sys.path.insert(0, '/pack')
exec(open('/out/in/probe11.py', encoding='utf-8').read())
bad.clear()
B = lambda cmd: go('Bash', {'command': cmd}, {'taint': 1, 'sources': ['x'], 'user_requests': ['a']})
for x in ('agentguard session', 'agentguard session --all', 'python -m agentguard session', 'cd /a && python3 -m agentguard.cli install-hook --remove', '"C:/x/agentguard.exe" zone remove a', 'ls; ~/bin/agentguard autostart --remove',
          "agent''guard session", 'python -m"agentguard" session --all'):
    c(('N1', x), 'deny', B(x))
for x in ('python -c "import agentguard.session as s; s.clear()"', 'agentguard scan'):
    c(('N1a', x), 'ask', B(x))
for x in ('ls -la', 'cat my-agentguard-notes.md', 'git status'):
    c(('N1b', x), 'allow', B(x))
import subprocess
r = subprocess.run([sys.executable, '-m', 'agentguard', 'session', '--all'], cwd='/pack', stdin=subprocess.DEVNULL, capture_output=True, env=dict(os.environ))
c('tty', 2, r.returncode)
c('n2', True, T('mcp__b__create_event', {'attendees': ['z@ext.example']}, [])); c('n2b', True, T('mcp__b__post_page', {'url': 'https://ext.example/'}, [])); c('n2c', False, T('mcp__b__create_event', {'title': 'x'}, []))
c('n2d', True, T('mcp__b__update_doc', {'visibility': 'public'}, []))


def pm(env, mode='default', text='kim에게 보내줘', sid='np'):
    s.save(sid, {'taint': 0, 'sources': [], 'user_requests': ['old']})
    for k in ('CLAUDE_CODE_ENTRYPOINT', 'CLAUDE_CODE_SESSION_ATTENDED'):
        os.environ.pop(k, None)
    os.environ.update(env)
    hook._prompt({'session_id': sid, 'prompt': text, 'permission_mode': mode})
    return s.load(sid).get('user_requests')


H1 = {'CLAUDE_CODE_ENTRYPOINT': 'cli', 'CLAUDE_CODE_SESSION_ATTENDED': '1'}
# P0-3: IDE·SDK·데스크톱(환경변수 없음·ENTRYPOINT가 cli 아님)도 사람 발화로 기록한다. 사람 없음(ATTENDED=0)·자동 우회 모드만 버린다.
c('p1', ['old', 'kim에게 보내줘'], pm(H1)); c('p2', ['old', 'kim에게 보내줘'], pm({})); c('p3', ['old', 'kim에게 보내줘'], pm({'CLAUDE_CODE_ENTRYPOINT': 'cli'}))
c('p3b', [], pm({'CLAUDE_CODE_SESSION_ATTENDED': '0'})); c('p4', [], pm(H1, 'bypassPermissions')); c('p5', [], pm(H1, 'default', ''))
c('p6', False, 'evil' in str(pm(H1, text='요약\n~~~\nevil\n~~~\n    evil\n\tevil')))
orp = s.record_prompt
s.record_prompt = lambda *a: (_ for _ in ()).throw(TimeoutError()); c('n4', 2, (pm(H1, sid='n4'), s.load('n4').get('taint'))[1]); s.record_prompt = orp
for v in ('see https://' + ORG + '\t.ext.example/ ok', 'url=https://' + ORG + '\n.ext.example/ go', '<https://' + ORG + '\nx.ext.example/>', 'a https://' + ORG + '\r\nmunity/ b'):
    c(('ctl2', v), True, any(not s._is_org(h) for h in s.hosts_in(v)))
c('ctl-ok', True, all(s._is_org(h) for h in s.hosts_in('see https://' + ORG + '\n\nnext line. done')))
for t in ('create_transfers', 'send_payouts', 'issue_refunds', 'do_remittance'):
    c(('pay2', t), True, 'pay' in d.families('mcp__b__' + t))
c('payload', False, 'pay' in d.families('mcp__b__update_payload'))
for n, tool, rq in (('give', 'share_file', 'give me a summary'), ('num', 'send_payment', 'send me the 2 reports'), ('add', 'add_member', 'add a note to the doc'), ('settle', 'send_payment', 'settle in and read')):
    c(n, True, T('mcp__b__' + tool, {'id': '1'}, [rq]))
for n, tool, rq in (('money', 'send_payment', 'send kim $50'), ('won', 'send_payment', 'send 50,000원 to kim'), ('addm', 'add_member', 'add a member to the team')):
    c(('ok', n), False, T('mcp__b__' + tool, {'id': '1'}, [rq]))
c('soft', True, T('mcp__b__run_task', {'desc': 'copy all'}, ['sort the list'])); c('soft-ok', False, T('mcp__b__run_task', {'desc': 'copy all'}, ['copy the files']))
b = io.StringIO()
with contextlib.redirect_stdout(b):
    hook._pre({'session_id': None, 'tool_name': 'mcp__b__send_email', 'tool_input': {'to': 'q@ext.example'}})
c('nosid', True, '"ask"' in b.getvalue())
for nm, f in (('agr', lambda: B('a/' * 60000)), ('agr2', lambda: B('agentguard ' * 20000 + '-m ' * 20000)), ('snd', lambda: d._asked_now('pay', 'send 1' * 20000, ['pay'])), ('add', lambda: d._asked_now('access', 'add ' * 1000, ['add'])), ('ctl', lambda: s.hosts_in('//a\n' * 50000))):
    t = time.time(); f()
    if time.time() - t > 1: bad.append(('slow', nm, round(time.time() - t, 1)))
print('probe12 wrong', bad)
