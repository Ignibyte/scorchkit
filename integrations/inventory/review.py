"""ScorchKit release review for the local Mac and the private Lima guest."""
import argparse
import contextlib
import fcntl
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import selectors
import signal
import socket
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
import uuid

HERE = Path(__file__).resolve().parent
RECORDS = runpy.run_path(str(HERE / 'observability.py'))
clean = RECORDS['clean']
RETENTION = 'Private local retention of redacted review prompts, answers and tool calls (v2).'
REPO = HERE.parents[1]
SOURCE = Path(os.environ.get('SCORCHKIT_INVENTORY_SOURCE', REPO)).resolve(strict=True)
HOME = Path.home()
LIMA = HOME / ".local/bin/limactl"
OMP = HOME / ".local/share/omp-chat/omp"
OMP_PIN = 'cf46730001de879bbceafdfbd7f1d915bf09ba3be5df55bb8c8eee8b42687bc8'
MANAGER = 'DeepSeek-V4.1-Flash-1214-Derisked'
ROLES = ('BUILD', 'AUDIT')
LIMIT = 1048576
INPUTS = {"root": "Cargo.lock", "console": "apps/scorchkit-console/Cargo.lock"}
SAFE_ENV = dict(PATH="/usr/bin:/bin", LANG="en_US.UTF-8", HOME=str(HOME))


def require(ok, issue):
    if not ok:
        raise ValueError(issue)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def unique(fields):
    result = dict(fields)
    require(len(result) == len(fields), 'duplicate field')
    return result


def private(path):
    mode = path.lstat()
    require(mode.st_uid == os.getuid() and stat.S_ISDIR(mode.st_mode) and
            not mode.st_mode & 0o077 and path == path.resolve(), 'unsafe state directory')


def read(path, bound=LIMIT):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), 'rb') as f:
        info = os.fstat(f.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_size <= bound, 'invalid local document')
        data = f.read(bound + 1)
        require(len(data) <= bound, 'document too large')
        return data


def command(args, data=b'', timeout=12, cwd=SOURCE):
    result = subprocess.run(args, cwd=cwd, input=data, env=SAFE_ENV, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=timeout, check=True)
    require(len(result.stdout) <= LIMIT, 'oversized command result')
    return result.stdout


def source(which):
    commit = command(['/usr/bin/git', 'rev-parse', '--verify', 'HEAD']).decode().strip()
    require(re.fullmatch('[a-f0-9]{40}', commit), 'unknown commit')
    path = INPUTS[which]
    raw = read(SOURCE / path)
    require(command(['/usr/bin/git', 'show', commit + ':' + path]) == raw,
            'local lockfile differs from the selected commit')
    return commit, raw


def build(path, selected_commit):
    if path is None:
        return None
    raw = read(path, 32768)
    doc = json.loads(raw, object_pairs_hook=unique)
    require(isinstance(doc, dict) and type(doc.get('verified')) is bool, 'invalid build record')
    commit = doc.get('source')
    require(commit is None or (isinstance(commit, str) and re.fullmatch('[a-f0-9]{40}', commit)),
            'invalid build source')
    status = 'source missing' if commit is None else (
        'source matches, issuer unverified' if commit == selected_commit else 'different source revision')
    return dict(record=digest(raw), reported_commit=commit, reported_check=doc['verified'], comparison=status,
                attribution='issuer authentication and event history not established')


def guest_client():
    binary = LIMA.stat()
    require(stat.S_ISREG(binary.st_mode) and binary.st_uid in (0, os.getuid()) and
            not binary.st_mode & 0o022, 'untrusted VM client')
    return [str(LIMA), 'shell', '--workdir=/', 'scorchkit', '--', 'sudo', '-n', '-u', 'scorch_inventory']


def observe(which, report):
    commit, raw = source(which)
    try:
        answer = command(guest_client() + ['/usr/bin/python3', '-I', '/opt/scorch-inventory/guest.py'],
                         raw, timeout=90, cwd='/')
    except subprocess.SubprocessError as exc:
        raise ValueError('Guest review unavailable. Check the scorchkit VM and inventory database.') from exc
    info = json.loads(answer, object_pairs_hook=unique)
    count, names = info['packages'], info['distinct']
    sha = digest(raw)
    citation = digest(f'inventory/v1:cargo_lock:{sha}:{count}'.encode())
    require(type(count) is int and type(names) is int and 0 < names <= count <= LIMIT
            and info['digest'] == sha and info['citation'] == citation and
            info['review'] == 'lock-' + sha[:55] and info['revision'] == 5, 'stale guest response')
    require(re.fullmatch('[a-f0-9]{64}', info['run_id']), 'missing guest run')
    inventory = dict(project='ScorchKit', inventory=which, commit=commit, packages=count,
                     distinct_names=names, citation=citation, lock_sha256=sha,
                     inventory_revision=info['revision'], build=build(report, commit))
    reference = info.get('record')
    if reference is not None:
        require(set(reference) == {'run', 'sha256'} and re.fullmatch('[0-9a-f]{32}', reference['run'])
                and re.fullmatch('[0-9a-f]{64}', reference['sha256']), 'invalid guest receipt')
    return inventory, info['run_id'], info['import_only'], reference


class History:
    """Persist open attempts separately so a dead process cannot supply an opinion."""
    def __init__(self, path):
        self.base = path.parent
        self.lock = threading.RLock()
        self.db = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
        self.db.execute('CREATE TABLE IF NOT EXISTS events (at INTEGER, case_id TEXT, session TEXT, '
                        'role TEXT, state TEXT, model TEXT, body TEXT)')
        self.case = '-'
        self.session = str(uuid.uuid4())

    def record(self, state, role='MANAGER', model='', body=None, session=None):
        with self.lock:
            self.db.execute('INSERT INTO events VALUES (?,?,?,?,?,?,?)',
                            (int(time.time()), self.case, session or self.session, role,
                             state, model, json.dumps(body)))

    def results(self, audit_model=None):
        with self.lock:
            rows = self.db.execute("SELECT role,session,state,model,body FROM events WHERE "
                                   "case_id=? AND state IN ('assigned','returned','unavailable') "
                                   "ORDER BY rowid", (self.case,))
            latest, completed = {}, {}
            for role, session, state, model, body in rows:
                if audit_model and role in ROLES and model != (audit_model if role == 'AUDIT' else MANAGER):
                    continue
                key = role if audit_model else role + '/' + model
                payload = json.loads(body)
                if state == 'returned' and role in ROLES:
                    try:
                        validate_opinion(payload, role, session)
                    except (ValueError, TypeError, KeyError):
                        state, payload = 'unavailable', 'invalid_opinion'
                latest[key] = dict(session=session, state='interrupted' if state == 'assigned' else state,
                                   model=model, opinion=payload if state == 'returned' else None)
                if state == 'unavailable':
                    latest[key]['reason'] = failure_code(payload)
                if state == 'returned':
                    completed[key] = latest[key]
            # Preserve an accepted reading independently of subsequent failed attempts.
            for key, prior in completed.items():
                if latest[key]['session'] != prior['session']:
                    latest[key] = dict(prior, last_attempt=latest[key])
            return latest

    def review_status(self, audit_model):
        selected = self.results(audit_model)
        outstanding = [role for role in ROLES if selected.get(role, {}).get('state') != 'returned']
        return dict(opinions_complete=not outstanding, outstanding=outstanding,
                    failures={r: selected[r]['reason'] for r in ROLES if 'reason' in selected.get(r, {})},
                    roles={role: selected.get(role, {}).get('state', 'missing') for role in ROLES})

    def manager_failure(self, audit_model):
        with self.lock:
            row = self.db.execute("SELECT state,body FROM events WHERE case_id=? AND role='MANAGER' "
                                  "AND model=? AND state IN ('manager-error','provider-answer','provider-request') "
                                  "AND session IN (SELECT session FROM events WHERE state='manager-roster' AND body=?) "
                                  "ORDER BY rowid DESC LIMIT 1", (self.case, MANAGER, json.dumps(audit_model))).fetchone()
        return failure_code(json.loads(row[1])) if row and row[0] == 'manager-error' else None

    def close(self):
        self.db.close()


def checked_opinion(text, role, assignment):
    require(len(text.encode()) <= 2048, 'oversized opinion')
    result = json.loads(text, object_pairs_hook=unique)
    validate_opinion(result, role, assignment)
    return result


def validate_opinion(result, role, assignment):
    require(isinstance(result, dict) and set(result) == {'control', 'assignment', 'opinion', 'rationale'}
            and result['control'] == role and result['assignment'] == assignment
            and result['opinion'] in ('supports', 'disputes', 'needs_context'),
            'incorrect review assignment')
    reason = result['rationale']
    require(isinstance(reason, str) and reason.strip() and reason.isprintable()
            and len(reason.encode()) <= 512 and not re.search(r'://|@|[/\\]|[A-Za-z0-9_-]{32}', reason),
            'unsafe rationale')


def run_child(cmd, cwd, env, data, timeout):
    # Child frames can include provider controls. Keep them in bounded memory only.
    deadline = time.monotonic() + timeout
    output = bytearray()
    with subprocess.Popen(cmd, cwd=cwd, env=env, start_new_session=True,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
        try:
            with selectors.DefaultSelector() as io:
                io.register(proc.stdout, selectors.EVENT_READ)
                if data:
                    io.register(proc.stdin, selectors.EVENT_WRITE)
                else:
                    proc.stdin.close()
                while io.get_map():
                    ready = io.select(max(0, deadline - time.monotonic()))
                    require(ready and time.monotonic() < deadline, 'review stopped')
                    for key, _ in ready:
                        if key.fileobj is proc.stdin:
                            data = data[os.write(key.fd, data[:512]):]
                            if not data:
                                io.unregister(key.fd)
                                proc.stdin.close()
                        else:
                            chunk = os.read(key.fd, min(65536, LIMIT + 1 - len(output)))
                            if not chunk:
                                io.unregister(key.fd)
                            output.extend(chunk)
                            require(len(output) <= LIMIT, 'review stopped')
            require(proc.wait(timeout=max(0, deadline - time.monotonic())) == 0, 'review failed')
            return bytes(output)
        finally:
            if proc.poll() is None:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()


def assistant_text(raw, model, specialist=False):
    events = [json.loads(line, object_pairs_hook=unique) for line in raw.splitlines()]
    messages = [e['message'] for e in events if e.get('type') == 'message_end'
                and e['message'].get('role') == 'assistant']
    require(messages and (not specialist or len(messages) == 1), 'missing terminal answer')
    terminal = messages[-1]
    require(terminal.get('model') == model and terminal.get('provider') == 'blackfrost'
            and terminal.get('stopReason') == 'stop', 'incorrect provider or incomplete answer')
    text = ''.join(item['text'] for item in terminal['content'] if item['type'] == 'text').strip()
    require(text and all(ch.isprintable() or ch in '\n\t' for ch in text), 'invalid answer text')
    return text


FAILURES = {
    'offline': 'No Blackfrost request was authorized.',
    'budget_exhausted': 'Request allowance exhausted. Reopen the review to continue.',
    'review_incomplete': 'Release review incomplete. BUILD and AUDIT opinions are required.',
    'unexpected_format': 'Unexpected Blackfrost response format.',
    'response_too_large': 'Blackfrost response too large.',
    'timeout': 'Blackfrost request timed out.',
    'connection': 'Blackfrost connection failed.',
    'truncated': 'Blackfrost stream ended early.',
    'invalid_response': 'Invalid Blackfrost response.',
    'model_mismatch': 'Blackfrost model mismatch.',
    'ambiguous': 'Ambiguous Blackfrost answer.',
    'declined': 'Blackfrost declined the request.',
    'output_limit': 'Blackfrost output limit reached.',
    'incomplete_answer': 'Incomplete Blackfrost answer.',
    'invalid_opinion': 'The specialist reply did not match its assignment.',
    'reviewer_failed': 'The specialist could not finish.',
    'unknown': 'Check provider access and the review history.',
}


def failure_code(value):
    # Earlier journals have null failure bodies. Never display free text from an error record.
    if isinstance(value, str) and (value in FAILURES or re.fullmatch(r'http_[1-5][0-9]{2}', value)):
        return value
    return 'unknown'


class ReviewError(Exception):
    """A bounded failure category with a local, displayable explanation."""
    def __init__(self, code):
        self.code = failure_code(code)
        super().__init__(FAILURES.get(self.code, f'Blackfrost returned HTTP {self.code[5:]}.'))


def request_stream(outgoing, key):
    try:
        with contextlib.closing(http.client.HTTPSConnection('blackfrostai.com', 443, timeout=25)) as conn:
            conn.request('POST', '/api/v1/chat/completions', outgoing, {
                'Content-Type': 'application/json', 'Authorization': 'Bearer ' + key})
            result = conn.getresponse()
            if result.status != 200:
                raise ReviewError(f'http_{result.status}')
            if result.getheader('Content-Type', '').split(';', 1)[0].strip().lower() != 'text/event-stream':
                raise ReviewError('unexpected_format')
            data = result.read(512 * 1024 + 1)
            if len(data) > 512 * 1024:
                raise ReviewError('response_too_large')
            return data
    except (socket.timeout, TimeoutError) as exc:
        raise ReviewError('timeout') from exc
    except (OSError, http.client.HTTPException) as exc:
        raise ReviewError('connection') from exc


def checked_stream(data, model, role, pending, required):
    """Check the entire single-choice stream before OMP can consume any of it."""
    packets = [line[5:].strip() for line in data.splitlines() if line.startswith(b'data:')]
    if not packets or packets.pop() != b'[DONE]' or not packets:
        raise ReviewError('truncated')
    finish = None
    completion = None
    has_text = has_tools = False
    deltas = []
    prose = []
    for i, packet in enumerate(packets):
        try:
            frame = json.loads(packet, object_pairs_hook=unique)
        except (ValueError, RecursionError) as exc:
            raise ReviewError('invalid_response') from exc
        if not isinstance(frame, dict):
            raise ReviewError('invalid_response')
        if frame.get('model') != model:
            raise ReviewError('model_mismatch')
        if 'id' in frame:
            if not isinstance(frame['id'], str) or not frame['id']:
                raise ReviewError('invalid_response')
            if completion is not None and frame['id'] != completion:
                raise ReviewError('ambiguous')
            completion = frame['id']
        choices = frame.get('choices')
        # A usage-only trailer may follow the finish, but no more answer chunks.
        if (finish is not None and i == len(packets) - 1 and choices == []
                and isinstance(frame.get('usage'), dict)):
            continue
        if finish is not None or not isinstance(choices, list) or len(choices) != 1:
            raise ReviewError('ambiguous')
        choice = choices[0]
        if (not isinstance(choice, dict) or type(choice.get('index')) is not int
                or choice['index'] != 0):
            raise ReviewError('ambiguous')
        delta = choice.get('delta')
        if not isinstance(delta, dict) or delta.get('role') not in (None, 'assistant'):
            raise ReviewError('invalid_response')
        if delta.get('refusal'):
            raise ReviewError('declined')
        content = delta.get('content')
        if content is not None and not isinstance(content, str):
            raise ReviewError('invalid_response')
        has_text |= bool(content and content.strip())
        has_tools |= bool(delta.get('tool_calls'))
        deltas.append(delta)
        prose.append(content or '')
        finish = choice.get('finish_reason')
        if finish == 'length':
            raise ReviewError('output_limit')
    if finish == 'tool_calls' and role == 'MANAGER' and has_tools:
        return False, deltas
    if finish != 'stop' or not has_text or has_tools:
        raise ReviewError('incomplete_answer')
    # Even a casual question may elicit an unsolicited claim of completion.
    if pending and (required or re.search(r'\b(?:review|checks|opinions)\s+(?:(?:is|are|now|all)\s+)*'
                                          r'(?:completed?|done|finished|returned)\b', ''.join(prose), re.I)):
        raise ReviewError('review_incomplete')
    return True, deltas


def completion(deltas, secrets):
    """Assemble accepted content before redaction. Omit provider identifiers and control data."""
    parts, requests = [], {}
    for delta in deltas:
        parts.append(delta.get('content') or '')
        for item in delta.get('tool_calls') or []:
            index = item['index']
            require(type(index) is int and 0 <= index < 32, 'invalid tool index')
            tool = requests.setdefault(index, dict(name='', arguments=''))
            for field in tool:
                tool[field] += item.get('function', {}).get(field, '')
    result = dict(content=''.join(parts), tools=list(requests.values()))
    for tool in result['tools']:
        require(tool['name'] == 'inventory_opinion', 'unexpected tool')
        args = json.loads(tool['arguments'], object_pairs_hook=unique)
        require(isinstance(args, dict) and set(args) == {'role'} and args['role'] in ROLES,
                'invalid tool arguments')
    return clean(result, secrets)


def safe_stream(answer, model, pending):
    """Return only checked text and calls. Never echo arbitrary provider frames to OMP."""
    tools = answer['tools']
    content = '' if pending and tools else answer['content']
    deltas = [dict(role='assistant', content='')]
    deltas.extend(dict(content=content[i:i+1024]) for i in range(0, len(content), 1024))
    if tools:
        deltas.append(dict(tool_calls=[dict(index=i, id='call_' + uuid.uuid4().hex,
                                           type='function', function=tool) for i, tool in enumerate(tools)]))
    frame = dict(id=uuid.uuid4().hex, model=model, object='chat.completion.chunk',
                 created=int(time.time()))
    data = bytearray()
    for delta in deltas + [{}]:
        choice = dict(index=0, delta=delta, finish_reason=None if delta else 'tool_calls' if tools else 'stop')
        data.extend(b'data: ' + RECORDS['encode'](dict(frame, choices=[choice])) + b'\n\n')
    data.extend(b'data: [DONE]\n\n')
    require(len(data) <= 512 * 1024, 'oversized answer')
    return data


def ask_to_share(args, facts, roster, history):
    """Choose a recipient for this exact observation, once, from a local terminal."""
    print(f"ScorchKit · {facts['inventory']} · {facts['commit']}")
    print(f"{facts['packages']} entries · {facts['distinct_names']} names · revision {facts['inventory_revision']}")
    print("Lock", facts['lock_sha256'])
    print("Citation", facts['citation'])
    print(RETENTION)
    report = facts['build']
    if report:
        print("Report", report['record'])
        print("Reported source", report['reported_commit'] or 'missing', '·', report['comparison'])
        print("Reported check", report['reported_check'], '·', report['attribution'])
    else:
        print("No build record selected")
    if args.codex:
        print("Codex · gpt-6-sol · Daybreak Blue requested · one independent build question")
        question = "Send these facts to Codex without OMP replies?"
    else:
        print(f"Blackfrost · manager and BUILD {MANAGER} · AUDIT {roster['AUDIT']}")
        prior = history.results(args.audit_model)
        for role in ROLES:
            if role in prior:
                item = prior[role]
                answer = item['opinion']
                print(role, item['state'], f"{answer['opinion']} · {answer['rationale']}" if answer
                      else item.get('reason', ''))
        print(f"Share these facts, role instructions, your questions and role replies for this session "
              f"(up to {args.request_limit} requests). Keep private records out of chat.")
        origin = 'environment' if os.environ.get('BLACKFROST_API_KEY') else 'OMP Chat – Blackfrost in Keychain'
        question = f"Connect to Blackfrost using {origin}? Enter stays offline."
    try:
        return input(question + ' [y/N] ').strip().lower() in ('y', 'yes')
    except EOFError:
        return False


def chat_credential(history):
    # Only after the operator chose this account in the foreground terminal.
    # Never put the value in an argument, child environment, file or log.
    history.record('keychain-requested')
    try:
        value = command(['/usr/bin/security', 'find-generic-password', '-s', 'local.omp-chat.blackfrost',
                         '-a', 'Blackfrost', '-w'], timeout=90, cwd='/').strip()
        require(re.fullmatch(rb'[A-Za-z0-9_.-]{32,220}', value), 'invalid Blackfrost credential')
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        history.record('keychain-unavailable')
        raise ValueError('OMP Chat Keychain access unavailable. Use --offline for local review.') from exc
    history.record('keychain-available')
    return value.decode('ascii')


def codex_read(summary, question, record):
    # Separate ephemeral reader. It never receives OMP replies or provider settings.
    prompt = ('Review these release inventory facts independently. Explain what is established '
              'and what remains unknown in at most 70 words. Do not call tools.\n' +
              encode(summary).decode() + '\n' + question)
    cmd = [str(HOME / '.local/bin/codex'), 'exec', '--ignore-user-config', '--ephemeral',
           '--skip-git-repo-check', '--no-subagents', '--sandbox', 'read-only',
           '-c', 'web_search="disabled"', '--model', 'gpt-6-sol', '--cyber-access-program',
           'daybreak_blue', '--color', 'never', '--json']
    for feature in ('apps', 'shell_tool', 'unified_exec', 'shell_snapshot', 'hooks'):
        cmd.extend(['--disable', feature])
    call = record.begin(0, 'completion', dict(prompt=prompt), 'unknown')
    try:
        with tempfile.TemporaryDirectory(dir='/private/tmp') as cwd:
            raw = run_child(cmd + ['-'], cwd, SAFE_ENV, prompt.encode(), 80)
        answer = independent_answer(raw)
    except Exception:
        record.end(call, dict(reason='unavailable'), 'failed')
        raise
    record.end(call, answer)
    return answer


def independent_answer(raw):
    events = [json.loads(line) for line in raw.splitlines()]
    require([e.get('type') for e in events] ==
            ['thread.started', 'turn.started', 'item.completed', 'turn.completed']
            and events[2]['item']['type'] == 'agent_message', 'incomplete independent reading')
    answer = events[2]['item']['text'].strip()
    require(answer and len(answer.encode()) <= 1536 and all(c.isprintable() or c == '\n' for c in answer),
            'invalid independent reading')
    return dict(interpretation=clean(answer), daybreak='Blue requested, backend selection unconfirmed')


class Endpoint(http.server.BaseHTTPRequestHandler):
    """Allow only the current native OMP session, never log prompts or authorization."""
    def log_message(self, *_):
        pass

    def setup(self):
        super().setup()
        self.connection.settimeout(8)

    def do_POST(self):
        app = self.server.app
        role, model, session = 'UNKNOWN', '', 'unidentified'
        try:
            token = self.headers.get('Authorization', '')
            require(token.startswith('Bearer '), 'missing session')
            with app.guard:
                role, model, session = app.sessions[token[7:]]
            length = int(self.headers.get('Content-Length', 0))
            require(0 <= length <= 65536 and 'Transfer-Encoding' not in self.headers, 'invalid length')
            if self.path == '/v1/chat/completions':
                payload = self.rfile.read(length)
                require(length == len(payload), 'incomplete request')
                response = app.complete(role, model, session, payload)
                return self.reply(200, response, 'text/event-stream')
            require(role == 'MANAGER' and not length, 'unrecognized operation')
            if self.path in ('/opened', '/turn-ended', '/closed'):
                app.history.record(self.path[1:], role, model, session=session)
                return self.reply(200, encode(app.summary()))
            require(self.path in ('/opinion/BUILD', '/opinion/AUDIT'), 'unknown opinion')
            opinion = app.review(self.path.split('/')[-1])
            self.reply(200, encode(opinion))
        except Exception as e:
            message = 'Review unavailable. Check provider access and consent.'
            issue = 'request_denied'
            if isinstance(e, ReviewError):
                message = issue = str(e)
                with app.guard:
                    app.failures[session] = e.code
                if role == 'MANAGER':
                    app.history.record('manager-error', role, model, e.code, session)
            app.history.record('request-denied', role, model, issue, session)
            with contextlib.suppress(OSError):
                self.reply(403, encode(dict(error=dict(message=message))))

    def reply(self, status, body, kind='application/json'):
        self.send_response(status)
        self.send_header('Content-Type', kind)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Runtime:
    def __init__(self, args, history, facts, key, record):
        self.args, self.history, self.facts, self.key = args, history, facts, key
        self.record = record
        self.agents = {history.session: 0}
        self.required = args.require_review
        self.criterion = 'answer'
        self.guard = threading.Lock()
        self.sessions = {}
        self.failures = {}
        self.locks = {r: threading.Lock() for r in ROLES}
        self.sent, self.answered, self.attempts = {}, set(), set()
        self.server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Endpoint)
        self.server.daemon_threads = False
        self.server.app = self
        self.port = self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    def current(self):
        commit, raw = source(self.args.inventory)
        require(commit == self.facts['commit'] and digest(raw) == self.facts['lock_sha256'] and
                self.facts['build'] == build(self.args.build, commit), 'source has changed')

    def summary(self):
        review = self.history.review_status(self.args.audit_model)
        states = review['roles'].copy()
        for role, reason in review['failures'].items():
            states[role] += f' ({reason})'
        roles = ', '.join(f'{role} {state}' for role, state in states.items())
        with self.guard:
            used = sum(self.sent.values())
        return f"Release review · {roles} · {used}/{self.args.request_limit} requests · no release approval"

    def requires_review(self, messages):
        # The explicit mode covers any language. For ordinary chat look only at the
        # current question, never at the manager instructions or a previous turn.
        if self.args.require_review:
            return True
        question = self.args.ask
        if question is None:
            question = next((m.get('content') for m in reversed(messages) if m['role'] == 'user'), '')
            if isinstance(question, list):
                question = ' '.join(item['text'] for item in question)
        self.criterion = ('count' if re.search(r'\b(?:how many|count)\b.{0,40}\b(?:packages?|entries)\b',
                                               question or '', re.I) else 'answer')
        return bool(re.search(r'\b(builds?|releases?|ship(?:ping)?|sign[- ]?off|deploy|deployment|'
                              r'publish|go[- ]?live|ready for production)\b', question or '', re.I))

    def complete(self, role, model, session, payload):
        """Keep credentials in the host and verify the provider's returned model before display."""
        request = json.loads(payload, object_pairs_hook=unique)
        require(request['model'] == model and request['stream'] is True, 'unexpected model')
        # OMP 19.8.4 advertises report_issue alongside extension tools.
        # Only the two inventory opinions belong in this conversation.
        tools = [t for t in request.get('tools', []) if t['function']['name'] != 'report_issue']
        require([t['function']['name'] for t in tools] ==
                (['inventory_opinion'] if role == 'MANAGER' else []), 'unexpected capability')
        body = {k: request[k] for k in ('model', 'messages', 'stream')}
        if tools:
            body['tools'] = tools
        for message in body['messages']:
            parts = message.get('content')
            if message['role'] == 'system' and isinstance(parts, str):
                message['content'] = re.sub(r'<workstation>.*?</workstation>', '', parts, flags=re.S)
            if message['role'] == 'user' and isinstance(parts, list):
                for part in parts:
                    require(part.get('type') == 'text', 'non-text input')
                    part['text'] = re.sub(r'/(?:private/)?tmp/ski[.][a-zA-Z0-9_-]+', '[workspace]', part['text'])
        body['max_tokens'] = 768
        if model == MANAGER:
            body['reasoning_effort'] = 'none'
        elif model == 'Muse-Glimmer-1.5-30B-Derisked':
            body['reasoning_effort'] = 'low'
        if role != 'MANAGER':
            body['response_format'] = {'type': 'json_object'}
        outgoing = encode(body)
        require(len(outgoing) <= 65536 and not any(s in outgoing for s in
                (b'/Users/', b'/tmp/', b'[[package]]', b'Bearer ', b'PRIVATE KEY')),
                'unsupported message')
        self.current()
        with self.guard:
            require(session in {v[2] for v in self.sessions.values()}, 'expired session')
            if role == 'MANAGER':
                self.required |= self.requires_review(body['messages'])
            denied = not self.key or sum(self.sent.values()) >= self.args.request_limit or (
                role != 'MANAGER' and self.sent.get(session))
            call = self.record.begin(self.agents[session], 'completion', body if self.key else {},
                                     'denied' if denied else 'allow')
            if denied:
                if not self.key:
                    self.history.record('provider-unavailable', role, model, session=session)
                reason = 'budget_exhausted' if self.key else 'offline'
                self.record.end(call, dict(reason=reason), 'denied')
                raise ReviewError(reason)
            self.sent[session] = self.sent.get(session, 0) + 1
            self.failures.pop(session, None)
            self.history.record('provider-request', role, model, session=session)
        try:
            data = request_stream(outgoing, self.key)
            pending = (role == 'MANAGER'
                       and not self.history.review_status(self.args.audit_model)['opinions_complete'])
            required = pending and self.requires_review(body['messages'])
            answered, deltas = checked_stream(data, model, role, pending, required)
            answer = completion(deltas, self.record.secrets)
        except Exception as error:
            if not self.record.failed:
                reason = error.code if isinstance(error, ReviewError) else 'invalid_response'
                self.record.end(call, dict(reason=reason), 'failed')
            blocked = isinstance(error, ReviewError) and error.code == 'review_incomplete'
            self.history.record('review-incomplete' if blocked else 'provider-failed', role, model, session=session)
            raise
        self.record.end(call, answer)
        data = safe_stream(answer, model, pending)
        self.current()
        self.history.record('provider-answer', role, model, session=session)
        if answered:
            with self.guard:
                self.answered.add(session)
        return data

    @contextlib.contextmanager
    def client(self, role, model, session, instruction):
        token = secrets.token_hex(32)
        with tempfile.TemporaryDirectory(prefix='ski.', dir='/private/tmp') as folder:
            root = Path(folder)
            agent = root / '.omp/agent'
            agent.mkdir(parents=True)
            # OMP otherwise spends another provider request proposing the operator's next question.
            (agent / 'config.yml').write_text('setupVersion: 3\ncomposer:\n  predictions: false\n'
                                              'spelling:\n  autocomplete: "off"\n')
            cfg = dict(baseUrl=f'http://127.0.0.1:{self.port}/v1', api='openai-completions',
                       apiKey='INVENTORY_SESSION', models=[dict(id=model, name=model, reasoning=False,
                                                               contextWindow=32768, maxTokens=768)])
            (agent / 'models.yml').write_bytes(encode(dict(providers=dict(blackfrost=cfg))))
            report = self.facts['build']
            env = dict(SAFE_ENV, HOME=folder, TMPDIR=folder, TERM='xterm-256color',
                       INVENTORY_BUILD=report['comparison'] if report else 'No build record selected',
                       OMP_DAEMON_IDLE_GRACE_MS='250', INVENTORY_SESSION=token,
                       INVENTORY_PORT=str(self.port),
                       INVENTORY_LABEL=f"ScorchKit · {self.facts['commit'][:10]} · {model} · " +
                                       ('live' if self.key else 'offline · no provider'),
                       INVENTORY_LINE=f"{self.facts['inventory']} · {self.facts['packages']} entries · " +
                                      f"{self.facts['distinct_names']} names · citation {self.facts['citation'][:12]}")
            profile = ('(version 1)(allow default)(deny network-outbound)'
                       f'(allow network-outbound (remote ip "localhost:{self.port}"))'
                       '(allow network-outbound (remote unix-socket))')
            cmd = ['/usr/bin/sandbox-exec', '-p', profile, str(OMP), '--cwd', folder, '--offline',
                   '--no-prewalk', '--no-title', '--no-session', '--no-context-files', '--no-rules',
                   '--no-lsp', '--no-extensions', '--no-skills', '--model', 'blackfrost/' + model,
                   '--agent-name', role, '--session-id', session, '--system-prompt', instruction]
            if role == 'MANAGER':
                cmd += ['--tools=inventory_opinion', '--trusted-extension', str(HERE / 'extension.ts')]
            else:
                cmd += ['--no-tools', '--tools=']
            with self.guard:
                self.sessions[token] = (role, model, session)
                self.record.secrets.add(token)
            try:
                yield cmd, env, folder
            finally:
                with self.guard:
                    self.sessions.pop(token, None)

    def review(self, role):
        with self.locks[role]:
            call = self.record.begin(0, 'inventory_opinion', dict(role=role))
            try:
                result, reused = self.opinion(role)
            except Exception:
                if not self.record.failed:
                    self.record.end(call, dict(reason='unavailable'), 'failed')
                raise
            if self.key:
                self.record.end(call, result, 'reused' if reused else 'returned')
            else:
                self.record.end(call, dict(reason='offline'), 'failed')
            return result

    def opinion(self, role):
        self.current()
        prior = self.history.results(self.args.audit_model).get(role)
        model = self.args.audit_model if role == 'AUDIT' else MANAGER
        if prior and ((prior['state'] == 'returned' and prior['model'] == model)
                      or role in self.attempts):
            return prior, True
        self.attempts.add(role)
        session = str(uuid.uuid4())
        agent = self.agents[session] = self.record.open(role, model, 0)
        self.history.record('assigned', role, model, session=session)
        skill = REPO / '.agents/skills' / ('scorchkit-review-' + role.lower()) / 'SKILL.md'
        failure = 'reviewer_failed'
        try:
            prompt = dict(id=session, control=role, evidence_digest=self.history.case,
                          observation=self.facts)
            task = read(skill).decode() + (
                '\nReturn the requested JSON immediately. Keep the rationale to one short sentence. '
                'The inventory source is observation.commit. Only observation.build.reported_commit '
                'can identify the reported build source. The record digest identifies the document.')
            with self.client(role, model, session, task) as (cmd, env, home):
                raw = run_child(cmd + ['--mode', 'json', '-p', encode(prompt).decode()],
                                home, env, b'', 55)
            require(session in self.answered, 'incomplete reviewer')
            failure = 'invalid_opinion'
            text = assistant_text(raw, model, specialist=True)
            result = checked_opinion(text, role, session)
            failure = 'reviewer_failed'
            self.current()
            self.history.record('returned', role, model, result, session)
        except Exception:
            self.history.record('unavailable', role, model, self.failures.get(session, failure), session)
        outcome = self.history.results(self.args.audit_model)[role]
        self.record.close(agent, 'returned' if outcome['state'] == 'returned' else 'failed',
                          dict(assignment=session))
        return outcome, False

    def manager(self):
        self.history.record('manager-roster', model=MANAGER, body=self.args.audit_model)
        instruction = read(HERE / 'manager.md').decode() + '\nApproved review facts and earlier opinions\n'
        if self.args.require_review:
            instruction += ('Obtain both BUILD and AUDIT opinions before any final answer in this session, '
                            'including simple counts. Reuse completed opinions.\n')
        prior = {r: v for r, v in self.history.results(self.args.audit_model).items() if r in ROLES}
        instruction += encode(dict(facts=self.facts, prior=prior)).decode()
        session = self.history.session
        with self.client('MANAGER', MANAGER, session, instruction) as (cmd, env, cwd):
            if self.args.ask:
                cmd.extend(['--mode', 'json', '-p', self.args.ask])
                try:
                    output = run_child(cmd, cwd, env, b'', 130)
                    require(session in self.answered and output.strip(), 'no live manager answer')
                    answer = assistant_text(output, MANAGER)
                except ValueError as exc:
                    problem = ReviewError(self.failures.get(session))
                    raise ValueError(f'No completed manager reply. {problem} {self.summary()}') from exc
                return self.summary() + '\n' + answer
            else:
                require(sys.stdin.isatty(), 'interactive terminal required')
                proc = subprocess.Popen(cmd, cwd=cwd, env=env)
                try:
                    proc.wait(timeout=8 * 3600)
                    require(proc.returncode == 0, 'OMP failed')
                finally:
                    if proc.poll() is None:
                        proc.terminate()
                        proc.wait(timeout=5)


def check_runtime():
    info = OMP.lstat()
    require(info.st_uid == os.getuid() and not info.st_mode & 0o077 and os.access(OMP, os.X_OK)
            and digest(read(OMP, 400000000)) == OMP_PIN, 'OMP 19.8.4 pin mismatch')


def run(args, history):
    if args.version:
        history.record('engine-version-requested')
        version = command(guest_client() + ['/opt/scorch-inventory/scorchkit', '--version'],
                          cwd='/').decode().strip()
        require(re.fullmatch(r'scorchkit [0-9]+\.[0-9]+\.[0-9]+', version), 'unexpected guest version')
        history.record('engine-version', body=version)
        print(version, '(Linux guest, inventory only)')
        return
    history.record('observe-' + args.inventory)
    facts, run_id, imports, guest = observe(args.inventory, args.build)
    guest_records = [guest]

    def recheck():
        current = observe(args.inventory, args.build)
        guest_records.append(current[3])
        return current[:2] == (facts, run_id)

    history.case = digest(encode([facts, run_id]))
    history.record('observed', body=facts)
    require(re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9_.-]{0,95}', args.audit_model), 'invalid reviewer model')
    if args.check:
        check_runtime()
        print(f"OMP 19.8.4 · {MANAGER} · ScorchKit {facts['commit'][:10]} · {facts['inventory']} "
              f"· citation {facts['citation'][:12]}")
        return
    roster = dict(MANAGER=MANAGER, BUILD=MANAGER, AUDIT=args.audit_model)
    offers = dict(blackfrost=digest(encode([history.case, RETENTION, 'Blackfrost', roster])),
                  codex=digest(encode([history.case, RETENTION, 'Codex', 'gpt-6-sol', 'daybreak_blue'])))
    if args.status:
        print(json.dumps(dict(case=history.case, facts=facts, inventory_run=run_id, import_only=imports, retention=RETENTION,
                              opinions=history.results(), blackfrost=roster,
                              review=history.review_status(args.audit_model),
                              manager_failure=history.manager_failure(args.audit_model),
                              independent='Codex gpt-6-sol, Daybreak Blue requested', approval=offers),
                         indent=2), flush=True)
        return
    require(args.ask is None or (args.ask.strip() and len(args.ask.encode()) < 2048
            and args.ask.isprintable()), 'invalid inventory question')
    recipient = 'codex' if args.codex else 'blackfrost'
    interactive = (not args.offline and args.share is None and args.ask is None and not args.review
                   and sys.stdin.isatty() and sys.stdout.isatty())
    if interactive:
        if ask_to_share(args, facts, roster, history):
            args.share = offers[recipient]
        else:
            history.record('declined-' + recipient)
            if args.codex:
                print('No Codex request sent.')
                return
    if args.share is not None:
        require(secrets.compare_digest(args.share, offers[recipient]),
                'review changed, check the summary and recipient')
        require(recheck(), 'source changed before sharing')
        history.record('approved-' + recipient, body=offers[recipient])
    if args.codex:
        require(args.share, 'confirm the exact independent reading with --share')
        session = str(uuid.uuid4())
        model = 'gpt-6-sol (requested)'
        record = RECORDS['Record'](history.base, 'independent', history.case)
        record.open('CODEX', model)
        history.record('assigned', 'CODEX', model, session=session)
        try:
            answer = codex_read(facts, 'What does this record establish about the build and attribution?', record)
            require(recheck(), 'source changed')
            history.record('returned', 'CODEX', model, answer, session)
        except Exception:
            history.record('unavailable', 'CODEX', model, session=session)
            if not record.failed:
                finish(record, 'failed', dict(backend='unobserved', guests=guest_records))
            raise
        finish(record, 'returned', dict(backend='unobserved', guests=guest_records))
        print(json.dumps(answer))
        return
    check_runtime()
    key = os.environ.get('BLACKFROST_API_KEY') if args.share else None
    if args.share:
        if interactive and not key:
            key = chat_credential(history)
        require(key and key.isascii() and key.isprintable() and len(key) <= 4096,
                'Blackfrost credential unavailable')
    if not key:
        print('Offline. No Blackfrost request authorized. Live answers unavailable.', flush=True)
    else:
        print('Blackfrost receives the approved facts, review instructions, participant replies '
              'and questions entered this session. Do not paste private records.', flush=True)
    record = RECORDS['Record'](history.base, 'specialist' if args.review else 'inventory',
                               history.case, [key] if key else [])
    def saved_opinions():
        if not key:
            return {}
        return {role: item for role, item in history.results(args.audit_model).items() if role in ROLES}

    record.open('HOST' if args.review else 'MANAGER', 'local' if args.review else MANAGER,
                context=dict(prior=saved_opinions(), roster=roster, guests=guest_records))
    runtime = Runtime(args, history, facts, key, record)
    outcome = 'failed'
    try:
        if args.review:
            result = runtime.review(args.review)
            output = json.dumps(result)
            outcome = 'returned' if result['state'] == 'returned' else 'failed'
        else:
            output = runtime.manager()
            outcome = 'returned'
    finally:
        runtime.close()
        required = [args.review] if args.review else list(ROLES) if runtime.required else []
        finish(record, outcome, dict(required=required, opinions=saved_opinions(), criterion=runtime.criterion,
                                     packages=facts['packages'], citation=facts['citation']))
    if output:
        print(output)
    if outcome == 'failed':
        raise ValueError(f"specialist unavailable. {ReviewError(result.get('reason'))}")


def finish(record, status, summary):
    record.close(0, status, summary)
    receipt = record.seal()
    print('Private review record', receipt['run'], receipt['sha256'], file=sys.stderr)


def main(engine=False, installed_build=False):
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=(
        'Inspect the Linux inventory engine. Use omp for review and scorchkit-reader for saved reports.'
        if engine else __doc__))
    parser.add_argument('--inventory', choices=INPUTS, default='root')
    report = parser.add_mutually_exclusive_group()
    report.add_argument('--build', type=Path, help='local build report with verified and optional source')
    report.add_argument('--inventory-only', action='store_true', help='omit the installed build record')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--status', action='store_true')
    parser.add_argument('--audit-model', default=MANAGER)
    if engine:
        parser.set_defaults(check=False)
        mode.add_argument('--version', action='store_true', help='identify the installed Linux inventory engine')
    else:
        parser.set_defaults(version=False)
        mode.add_argument('--check', action='store_true', help='verify runtime and guest observation locally')
        sharing = parser.add_mutually_exclusive_group()
        sharing.add_argument('--share', metavar='APPROVAL', help='approve this review and recipient for this invocation')
        sharing.add_argument('--offline', action='store_true', help='open without a provider or Keychain prompt')
        parser.add_argument('--request-limit', type=int, choices=range(1, 21), default=20, metavar='N',
                            help='maximum Blackfrost requests including all roles this session (1 to 20)')
        mode.add_argument('--review', choices=ROLES)
        mode.add_argument('--codex', action='store_true')
        mode.add_argument('--ask', help='one question about the inventory')
        parser.add_argument('--require-review', action='store_true',
                            help='require BUILD and AUDIT opinions before any manager answer')
    args = parser.parse_args()
    if engine:
        args.status = True
    elif args.offline and args.codex:
        parser.error('--offline cannot request Codex')
    elif args.require_review and (args.review or args.codex or args.status or args.check):
        parser.error('--require-review applies to a manager question or interactive session')
    state = HOME / '.local/share/scorchkit-inventory'
    if installed_build and args.inventory == 'root' and not args.inventory_only and args.build is None:
        args.build = state / 'installed-build.json'
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    private(state)
    with open(state / 'session.lock', 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        history = History(state / 'history.sqlite')
        try:
            run(args, history)
        except BaseException:
            history.record('interrupted')
            raise
        finally:
            history.close()


def cli(engine=False, installed_build=False):
    try:
        main(engine, installed_build)
    except KeyboardInterrupt:
        sys.exit(130)
    except (ValueError, TypeError, KeyError, OSError, subprocess.SubprocessError, sqlite3.Error) as error:
        reason = str(error) if type(error) is ValueError else type(error).__name__
        print('Review incomplete.', reason, file=sys.stderr)
        sys.exit(1)


if __name__ == '__main__':
    cli()
