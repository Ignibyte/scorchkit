"""Offline CLI regression checks with the pinned Mac OMP and a disposable history."""
import http.client
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import socket
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
READER = HERE.parent / 'project/analysis/review.py'
MODEL = 'DeepSeek-V4.1-Flash-1214-Derisked'
MARKER = 'private-fixture-do-not-display'
ANSWER = 'This is the fixture inventory.'
CLAIM = 'The requested review is complete.'
LARGE = 'Résumé · ' + ' '.join(hashlib.sha256(str(i).encode()).hexdigest() for i in range(600)) + ' · tail'
PLANS = {'delegate': ['AUDIT'], 'no_review': [], 'build_only': ['BUILD'],
         'audit_outage': ['AUDIT'], 'both': ['BUILD', 'AUDIT']}

# The production CLI still reads and verifies the checkout's committed lockfile.
GUEST = r'''#!/usr/bin/python3 -I
import hashlib, json, re, sys, uuid
if sys.argv[-1] == '--version':
    print('scorchkit 3.0.0')
    sys.exit(0)
data = sys.stdin.buffer.read()
names = re.findall(rb'^\[\[package\]\]\nname = "([^"]+)"', data, re.M)
sha = hashlib.sha256(data).hexdigest()
citation = hashlib.sha256(f'inventory/v1:cargo_lock:{sha}:{len(names)}'.encode()).hexdigest()
receipt = dict(run=uuid.uuid4().hex, sha256=hashlib.sha256(data + b'fixture record').hexdigest())
print(json.dumps(dict(packages=len(names), distinct=len(set(names)), digest=sha, citation=citation, record=receipt,
                      review='lock-' + sha[:55], revision=5, run_id='a' * 64, import_only=True)))
'''


class FixtureConnection:
    """Replace HTTPS only in the disposable CLI process. OMP uses the normal loopback adapter."""
    def __init__(self, host, port, timeout):
        assert (host, port, timeout) == ('blackfrostai.com', 443, 25)
        self.kind = os.environ['REPLY_FIXTURE']
        self.status = 503 if self.kind == 'outage' else 200

    def request(self, method, path, body, headers):
        assert (method, path) == ('POST', '/api/v1/chat/completions')
        assert headers['Authorization'] == 'Bearer fixture-only'
        self.request_body = json.loads(body)
        assert self.request_body['model'] == MODEL and self.request_body['stream'] is True
        print('fixture request', file=sys.stderr)

    def getresponse(self):
        if self.kind == 'timeout':
            raise socket.timeout(MARKER)
        if self.kind == 'audit_outage' and 'response_format' in self.request_body:
            self.status = 503
        return self

    def getheader(self, name, default):
        return 'text/event-stream; charset=utf-8'

    def close(self):
        pass

    def read(self, size):
        assert size == 512 * 1024 + 1
        model = MARKER if self.kind == 'mismatch' else MODEL
        body = self.request_body
        specialist = 'response_format' in body
        plan = [] if specialist else PLANS.get(self.kind, [])
        step = sum(m['role'] == 'tool' for m in body['messages'])
        text = CLAIM if self.kind in PLANS and self.kind != 'delegate' else ANSWER
        if self.kind == 'redacted':
            text = ('fixture-only Authorization: Bearer ' + MARKER + '\nCookie: first=1; next=' +
                    MARKER + '\n/Users/' + MARKER)
        if self.kind == 'large':
            text = LARGE
        if self.kind == 'count':
            summary = next(m['content'] for m in body['messages']
                           if m['role'] == 'system' and '"packages":' in m['content'])
            text = re.search(r'"packages":(\d+)', summary)[1] + ' package entries.'
        if specialist:
            prompt = body['messages'][-1]['content']
            if isinstance(prompt, list):
                prompt = ''.join(part['text'] for part in prompt)
            fields = dict(re.findall(r'"(id|control)"\s*:\s*"([a-zA-Z0-9-]+)"', prompt))
            text = json.dumps(dict(control=fields['control'], assignment=fields['id'],
                                   opinion='needs_context', rationale='Release record missing.'))

        def frame(choices, completion='fixture', **extra):
            obj = dict(id=completion, object='chat.completion.chunk', created=123, metadata=MARKER,
                       model=model, choices=choices, **extra)
            return 'data: ' + json.dumps(obj) + '\n\n'

        def chunk(delta, finish=None, index=0):
            completion = MARKER if finish and self.kind == 'other-id' else 'fixture'
            return frame([dict(index=index, delta=delta, finish_reason=finish)], completion)

        data = chunk(dict(role='assistant', content=''))
        if step < len(plan):
            if self.kind == 'build_only':
                data += chunk(dict(content=CLAIM))
            call = dict(index=0, id=f'call_{step}', type='function',
                        function=dict(name='inventory_opinion', arguments=json.dumps(dict(role=plan[step]))))
            data += chunk(dict(tool_calls=[call])) + chunk({}, 'tool_calls')
        else:
            if self.kind == 'build_only' and not specialist:
                assert not any(m.get('content') == CLAIM for m in body['messages'])
            data += chunk(dict(content=text[:4])) + chunk(dict(content=text[4:]))
            if self.kind == 'other-choice':
                data += chunk(dict(content=MARKER), index=1)
            data += chunk({}, 'length' if self.kind in ('cutoff', 'mixed') else 'stop')
            if self.kind in ('mixed', 'duplicate'):
                data += chunk({}, 'stop', int(self.kind == 'mixed'))
            if self.kind == 'usage':
                data += frame([], usage=dict(prompt_tokens=10, completion_tokens=7, total_tokens=17))
        if self.kind != 'truncated':
            data += 'data: [DONE]\n\n'
        return data.encode()


def installation(home):
    folder = home / '.local/bin'
    env = dict(HOME=str(home), LANG='en_US.UTF-8', PATH=f'{folder}:/usr/bin:/bin')
    state = home / '.local/share/scorchkit-inventory'

    def invoke(script, *args, ok=True):
        result = subprocess.run([sys.executable, '-I', HERE / script, *args], env=env,
                                capture_output=True, text=True, timeout=60)
        assert result.returncode == int(not ok), (script, args, result.stderr)
        return result.stdout if ok else result.stderr

    verify = ['stage.py', '--verify-installed']
    assert 'failed' in invoke(*verify, ok=False)
    assert not state.exists()
    state.mkdir(mode=0o700)
    (state / 'installed-build.json').write_text('{"verified":false}')
    invoke('install.py', 'activate', '--installed-build')
    invoke('install.py', 'native')
    links = {folder / name: os.readlink(folder / name) for name in ('omp', 'omp-inventory', 'scorchkit')}
    before = set(state.iterdir())
    assert 'passed' in invoke(*verify, '--installed-build')
    assert 'failed' in invoke(*verify, ok=False)
    asset = (folder / 'omp-inventory').resolve().parent / 'integrations/inventory/manager.md'
    previous = asset.read_bytes()
    changed = bytes([previous[0] ^ 1]) + previous[1:]
    asset.chmod(0o600)
    asset.write_bytes(changed)
    asset.chmod(0o400)
    assert 'failed' in invoke(*verify, '--installed-build', ok=False)
    assert asset.read_bytes() == changed
    assert set(state.iterdir()) == before and all(os.readlink(path) == link for path, link in links.items())
    print('Installed inventory comparison detected changed settings and instructions without switching commands.')


def terminal(home, session):
    """Exercise the native widget and a mixed text plus tool turn with BUILD already saved."""
    env = dict(HOME=str(home), LANG='en_US.UTF-8', PATH='/usr/bin:/bin', TMPDIR=str(home),
               REPLY_FIXTURE='build_only', BLACKFROST_API_KEY='fixture-only', TERM='xterm-256color', SHELL='/bin/sh')
    tmux = [shutil.which('tmux'), '-S', home / 'terminal', '-f', '/dev/null']

    def command(*args, check=True):
        return subprocess.run([*tmux, *args], env=env, capture_output=True, text=True, timeout=5, check=check)

    def screen(expected):
        for _ in range(180):
            view = command('capture-pane', '-p', '-S', '-').stdout
            assert all(value not in view for value in (CLAIM, MARKER, 'fixture-only'))
            if expected in view:
                return view
            time.sleep(.25)
        raise AssertionError(expected)

    command('new-session', '-d', '-x', '160', '-y', '40', '-s', 'review',
            sys.executable, '-I', __file__, '--fixture', *session, '--request-limit', '5')
    try:
        assert 'BUILD returned, AUDIT missing' in screen('0/5 requests')
        command('send-keys', 'Can we ship this release?', 'Enter')
        view = screen('2/5 requests')
        assert 'Release review incomplete' in view and 'no release approval' in view
        command('send-keys', '/quit', 'Enter')
        for _ in range(80):
            if command('has-session', check=False).returncode:
                return
            time.sleep(.25)
        raise AssertionError('interactive review still open')
    finally:
        command('kill-server', check=False)


def replay(command, *args, ok=True):
    check = subprocess.run([sys.executable, '-I', READER, command, *args],
                           capture_output=True, text=True, timeout=15)
    assert (check.returncode == 0) == ok, (command, check.stderr)
    assert not any(v in check.stdout + check.stderr for v in (MARKER, 'fixture-only'))
    return check.stdout


def inspect_record(path):
    data = (path / 'manifest.json').read_bytes()
    manifest = json.loads(data)
    assert hashlib.sha256(data).hexdigest() == (path / 'seal').read_text()
    last, blobs, timeline = '0' * 64, set(), []
    for row in map(json.loads, (path / 'events.jsonl').read_text().splitlines()):
        assert row['previous'] == last and row['ordinal'] == len(timeline) + 1
        last = row.pop('checksum')
        canonical = json.dumps(row, sort_keys=True, separators=(',', ':')).encode()
        assert hashlib.sha256(canonical).hexdigest() == last
        blob = (path / 'blobs' / row['blob']).read_bytes()
        assert hashlib.sha256(blob).hexdigest() == row['blob']
        blobs.add(row['blob'])
        timeline.append((row, json.loads(blob)))
    assert manifest['head'] == last and manifest['count'] == len(timeline)
    assert set(os.listdir(path / 'blobs')) == blobs
    return timeline


def exercise(home, omp):
    guest = home / '.local/bin/limactl'
    guest.parent.mkdir(parents=True)
    guest.write_text(GUEST)
    guest.chmod(0o700)
    runtime = home / '.local/share/omp-chat/omp'
    runtime.parent.mkdir(parents=True)
    shutil.copyfile(omp, runtime)
    runtime.chmod(0o700)
    installation(home)

    state = home / '.local/share/scorchkit-inventory'
    records = state / 'observability'
    captured = []

    def run(kind, *args, error=None, requests=1):
        env = dict(HOME=str(home), LANG='en_US.UTF-8', PATH='/usr/bin:/bin', TMPDIR=str(home),
                   REPLY_FIXTURE=kind, BLACKFROST_API_KEY='fixture-only')
        result = subprocess.run([sys.executable, '-I', __file__, '--fixture', *args],
                                env=env, capture_output=True, text=True, timeout=90)
        assert all(value not in result.stdout + result.stderr for value in (MARKER, 'fixture-only'))
        assert result.stderr.count('fixture request') == requests, (kind, result.stderr)
        assert result.returncode == int(error is not None), (kind, result.stderr)
        if '--status' not in args:
            match = re.search(r'Private review record ([0-9a-f]{32}) ([0-9a-f]{64})', result.stderr)
            assert match, kind
            path = records / match[1]
            captured.append(path)
            verified = json.loads(replay('verify', path, '--pin', match[2]))
            assert verified['integrity'] == 'pinned'
            timeline = inspect_record(path)
            assert sum(row['kind'] == 'model' and row['status'] == 'allow'
                       for row, _ in timeline) == requests
            passed = error is None and '--codex' not in args
            card = json.loads(replay('score', path, ok=passed))
            assert card['verdict'] == ('PASS' if passed else 'FAIL')
            assert card['schema'] == 'scorchkit.scorecard/v2'
        if error:
            assert error in result.stderr, (kind, result.stderr)
            assert all(value not in result.stdout + result.stderr for value in (ANSWER, CLAIM)), kind
        return result.stdout if '--status' in args else result.stdout.strip().split('\n')[-1]

    def status(*options):
        raw = run('offline', '--status', *options, requests=0)
        return json.loads(raw)

    baseline = status()
    assert not records.exists()
    share = ['--share', baseline['approval']['blackfrost']]
    ask = [*share, '--request-limit', '1', '--ask', 'Summarize the inventory.']
    review = [*share, '--request-limit', '1', '--review', 'AUDIT']
    for kind, reason in [('outage', 'HTTP 503'), ('timeout', 'timed out'), ('mismatch', 'model mismatch'),
                         ('cutoff', 'output limit'), ('truncated', 'stream ended early'),
                         ('other-choice', 'Ambiguous'), ('other-id', 'Ambiguous'), ('duplicate', 'Ambiguous')]:
        run(kind, *ask, error=reason)
        if kind in ('outage', 'mismatch'):
            expected = 'http_503' if kind == 'outage' else 'model_mismatch'
            assert status()['manager_failure'] == expected
    assert run('usage', *ask) == ANSWER
    direct = captured[-1]
    assert ANSWER in replay('report', direct)
    assert json.loads(replay('score', direct))['provenance']['given'] == ['citation', 'packages']
    assert run('large', *ask) == LARGE
    assert inspect_record(captured[-1])[2][1]['content'] == LARGE
    assert '[redacted]' in run('redacted', *ask[:-1], 'Summary password=' + MARKER)
    assert run('count', *ask[:-1], 'How many package entries are there?').endswith(' package entries.')
    assert status()['manager_failure'] is None
    failed = json.loads(run('mixed', *review, error='output limit'))
    assert failed['state'] == 'unavailable' and failed['opinion'] is None and failed['reason'] == 'output_limit'
    role = 'AUDIT/' + MODEL
    assert status()['opinions'] == {role: failed}
    recovered = json.loads(run('usage', *review))
    assert recovered['state'] == 'returned' and recovered['session'] != failed['session']
    assert recovered['opinion']['assignment'] == recovered['session']
    assert json.loads(run('offline', *review, requests=0)) == recovered
    # A valid manager tool turn can reuse the accepted opinion and finish on its second request.
    assert run('delegate', *share, '--request-limit', '2', '--ask', 'Ask AUDIT.', requests=2) == ANSWER
    after = status()
    assert after['opinions'] == {role: recovered} and after['facts'] == baseline['facts']
    print('Inventory CLI passed stream validation, diagnostics, recovery, reuse and delegation.')

    case = ['--inventory', 'console']
    initial = status(*case)
    session = [*case, '--share', initial['approval']['blackfrost']]
    question = ['--ask', 'Do the build and audit records support this release?']
    incomplete = 'Release review incomplete'
    assert initial['review']['outstanding'] == ['BUILD', 'AUDIT']
    run('no_review', *session, *question, error=incomplete)
    run('no_review', *session, '--ask', 'Summarize the inventory.', error=incomplete)
    run('usage', *session, '--ask', 'Can we deploy this to production?', error=incomplete)
    run('usage', *session, '--require-review', '--ask', 'Ready?', error=incomplete)
    assert status(*case)['manager_failure'] == 'review_incomplete'
    assert status(*case, '--audit-model', 'alternate')['manager_failure'] is None
    run('build_only', *session, '--request-limit', '2', *question, requests=2, error='allowance exhausted')
    partial = status(*case)
    assert partial['manager_failure'] == 'budget_exhausted' and partial['review']['outstanding'] == ['AUDIT']
    build = partial['opinions']['BUILD/' + MODEL]
    run('build_only', *session, *question, requests=2, error=incomplete)
    terminal(home, session)
    run('audit_outage', *session, *question, requests=3, error=incomplete)
    outage = status(*case)
    missing = outage['opinions'][role]
    assert not outage['review']['opinions_complete'] and outage['review']['outstanding'] == ['AUDIT']
    assert outage['review']['failures'] == {'AUDIT': 'http_503'}
    assert missing['state'] == 'unavailable' and missing['reason'] == 'http_503' and missing['opinion'] is None
    assert run('both', *session, '--require-review', *question, requests=4) == CLAIM
    fresh = captured[-1]
    timeline = inspect_record(fresh)
    assert [body['role'] for row, body in timeline if row['kind'] == 'open'] == ['MANAGER', 'AUDIT']
    assert [body['role'] for row, body in timeline if row['kind'] == 'tool'] == ['BUILD', 'AUDIT']
    assert [row['status'] for row, body in timeline if row['kind'] == 'result'
            and row['name'] == 'inventory_opinion'] == ['reused', 'returned']
    assert 'Release record missing.' in replay('report', fresh)
    complete = status(*case)
    assert complete['review']['opinions_complete'] and complete['review']['outstanding'] == []
    assert not complete['review']['failures']
    assert complete['facts'] == initial['facts'] and complete['manager_failure'] is None
    assert complete['opinions']['BUILD/' + MODEL] == build
    assert complete['opinions'][role]['session'] != missing['session']
    assert complete['opinions'][role]['opinion']['opinion'] == 'needs_context'
    assert status(*case, '--audit-model', 'alternate')['review']['outstanding'] == ['AUDIT']
    assert run('both', *session, *question, requests=3) == CLAIM
    assert status(*case) == complete and status() == after
    independent = guest.with_name('codex')
    independent.write_text("""#!/usr/bin/python3 -I
import json, sys
assert '--no-subagents' in sys.argv and 'build and attribution' in sys.stdin.read()
for kind in ('thread.started', 'turn.started', 'item.completed', 'turn.completed'):
    print(json.dumps(dict(type=kind, metadata='private-fixture-do-not-display',
                          item=dict(type='agent_message', text='Independent fixture.'))))
""")
    independent.chmod(0o700)
    run('offline', '--codex', '--share', baseline['approval']['codex'], requests=0)
    assert 'Independent fixture.' in replay('report', captured[-1])
    assert json.loads(replay('score', '--compare', direct, fresh)) == [
        json.loads(replay('score', folder)) for folder in (direct, fresh)]
    for file in [state / 'history.sqlite', *records.rglob('*')]:
        assert not file.stat().st_mode & 0o077
        if file.is_file():
            assert all(s.encode() not in file.read_bytes() for s in (MARKER, 'fixture-only', str(home)))
    assert 'legacy-unverified' in replay('verify', state / 'history.sqlite', ok=False)
    runpy.run_path(str(HERE / 'test_guest.py'))['exercise'](replay)
    runpy.run_path(str(READER.with_name('test_review.py')))['exercise'](direct, fresh, replay)
    records.chmod(0o755)
    try:
        denied = subprocess.run([sys.executable, '-I', __file__, '--fixture', *ask],
                                env=dict(HOME=str(home), LANG='en_US.UTF-8', PATH='/usr/bin:/bin',
                                         REPLY_FIXTURE='usage', BLACKFROST_API_KEY='fixture-only'),
                                capture_output=True, text=True, timeout=15)
        assert denied.returncode == 1 and 'Invalid private review record' in denied.stderr
        assert 'fixture request' not in denied.stderr
    finally:
        records.chmod(0o700)
    print('Complete review payloads, pins, redaction, comparison and damaged records checked.')
    print('Release coverage, request budget, scoped errors, resumed AUDIT and reuse passed.')


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Assertions are required')
    if sys.argv[1:2] == ['--fixture']:
        http.client.HTTPSConnection = FixtureConnection
        sys.argv = [str(HERE / 'review.py'), *sys.argv[2:]]
        runpy.run_path(sys.argv[0], run_name='__main__')
    else:
        os.umask(0o077)
        with tempfile.TemporaryDirectory(dir='/private/tmp', prefix='inventory-replay.') as folder:
            exercise(Path(folder), Path(sys.argv[1]))
