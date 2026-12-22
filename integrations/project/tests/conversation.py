"""Interactive acceptance through native OMP and an isolated loopback model."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import shlex
import subprocess
import threading
import time
import uuid


def reply(content):
    return {'content': content}, 'stop'


def call(name, **args):
    return {'tool_calls': [dict(index=0, id='call_' + uuid.uuid4().hex, type='function',
                               function=dict(name=name, arguments=json.dumps(args)))]}, 'tool_calls'


class Rehearsal(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        length = int(self.headers.get('content-length', '0'))
        if self.path != '/v1/chat/completions' or not 0 < length < 2 << 20:
            self.send_error(400)
            return
        req = json.loads(self.rfile.read(length))
        delta, finish = self.server.model(req)
        body = ''
        for part, reason in [({'role': 'assistant', **delta}, None), ({}, finish)]:
            frame = dict(id='chatcmpl-acceptance', object='chat.completion.chunk', model=req['model'],
                         created=int(time.time()), choices=[dict(index=0, delta=part, finish_reason=reason)])
            body += 'data: ' + json.dumps(frame) + '\n\n'
        data = (body + 'data: [DONE]\n\n').encode()
        self.send_response(200)
        self.send_header('Content-Type', 'text/event-stream')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class Review:
    def __init__(self, project, citation, pair=('BUILD', 'AUDIT'), provider='review-test', model='rehearsal'):
        self.provider, self.model = provider, model
        names = {'TENANT': 'tenancy', 'REPORT': 'report-builder'}
        self.roles = {role: 'sk-' + names.get(role, role.lower()) for role in pair}
        self.project = project
        self.citation = citation
        self.sent = False
        self.children = set()
        self.done = False
        self.error = ''

    def __call__(self, req):
        tools = {t['function']['name']: t['function'] for t in req.get('tools', [])}
        messages = req['messages']
        system = str(messages[0]['content'])
        transcript = json.dumps(messages)
        if req.get('model') != self.model:
            self.error = 'Unexpected model in request'
            return reply(self.error)
        role = re.search(r'ScorchKit role ([A-Z]+)\.', system)
        if '<title' in transcript[-1050:]:
            return reply('<title>Review local inventory</title>')
        if role:
            control = role[1]
            allowed = {'report_issue'}
            if control == 'REPORT':
                required = {'read', 'write', 'edit'}
                if not required.issubset(tools):
                    self.error = 'Report builder missing tools: ' + ', '.join(sorted(required - tools.keys()))
                    return reply(self.error)
                allowed.update(required)
            if (control not in self.roles or 'ScorchKit local summary' in system or self.citation not in transcript or
                    'test-' + control not in transcript or set(tools) - allowed):
                self.error = 'Reviewer received an unexpected brief, summary or tools'
                return reply(self.error)
            self.children.add(control)
            return reply(json.dumps(dict(assignment='test-' + control, control=control,
                                         opinion='needs_context', rationale='Observation-' + control)))
        if not tools:
            return reply('<title>Review local inventory</title>')
        if self.project is None:
            self.done = 'ScorchKit' not in system and 'sk-build' not in str(tools) and self.citation not in transcript
            if not self.done:
                self.error = 'Project leaked outside its folder'
            return reply('Ordinary session')
        if ('scorchkit-model-setup: Help choose, configure, switch or troubleshoot' not in system or
                'blackfrost' in system.lower() or
                'ScorchKit project manager' not in system or 'scorchkit-project-review' not in system or
                'ScorchKit local summary' not in system or '"name":"' + self.project + '"' not in system or
                not all('sk-' + r in str(tools.get('task')) for r in
                        ('build', 'audit', 'close', 'session', 'tenancy', 'report-builder'))):
            self.error = 'Missing project guidance, summary or roles'
            return reply(self.error)
        if not self.citation:
            self.done = '"records":0' in system and '"latest":null' in system
            if not self.done:
                self.error = 'Expected an empty project'
            return reply('Empty ' + self.project)
        if not self.sent:
            if self.citation not in system or '"packages":2' not in system:
                self.error = 'Project context unavailable'
                return reply(self.error)
            self.sent = True
            return call('task', context='Review this local count only. Citation ' + self.citation, tasks=[
                dict(agent=self.roles[control], name=control.title() + 'Review',
                     task='Review the supplied count. Control ' + control + '. Assignment test-' + control,
                     solutionSpace='One opinion on retained data only') for control in self.roles
            ], wake='all')
        if all('Observation-' + key in transcript for key in self.roles):
            self.done = True
            return reply('Reviewed ' + self.project + ' ' + self.citation[:12])
        return reply('Waiting for observations')


def interact(folder, env, model, *, launch=('omp',), startup_seconds=15, managed=None):
    server = ThreadingHTTPServer(('127.0.0.1', 0), Rehearsal)
    server.model = model
    threading.Thread(target=server.serve_forever, daemon=True).start()
    home = Path(env['HOME']) / '.omp/agent'
    home.mkdir(parents=True, exist_ok=True)
    (home / 'config.yml').write_text(f"""setupVersion: 3
startup:
  checkUpdate: false
models:
  offline: true
modelRoles:
  default: '{model.provider}/{model.model}'
spelling:
  autocomplete: 'off'
""")
    if managed:
        with (home / 'config.yml').open('a') as config:
            config.write('mcp: ' + json.dumps(managed['mcp']) + '\n')
            config.write('tools:\n  commands: false\n  approvalMode: always-ask\n')
    (home / 'models.yml').write_text(f"""providers:
  {model.provider}:
    baseUrl: http://127.0.0.1:{server.server_port}/v1
    api: openai-completions
    apiKey: REVIEW_TEST
    models:
      - id: {model.model}
        name: Rehearsal
        reasoning: false
        contextWindow: 131072
        maxTokens: 1024
""")
    sock = 'review-' + uuid.uuid4().hex[:12]
    def tmux(*args, check=True):
        return subprocess.run(['tmux', '-L', sock, '-f', '/dev/null', *args], cwd=folder,
                              env=dict(env, SHELL='/bin/bash', TERM='xterm-256color', REVIEW_TEST='fixture'),
                              capture_output=True, text=True, check=check, timeout=10).stdout
    try:
        tmux('new-session', '-d', '-x', '144', '-y', '42', '-s', 'manager', '-c', str(folder),
             'exec ' + shlex.join(launch))
        for _ in range(4 * startup_seconds):
            screen = tmux('capture-pane', '-p')
            if 'Rehearsal' in screen and (not model.project or model.project + ' · ScorchKit' in screen):
                break
            time.sleep(0.25)
        else:
            raise RuntimeError('Native OMP failed to display the expected project and test provider')
        reviewing = bool(model.project and model.citation)
        names = ' and '.join(model.roles.values())
        prompt = (f'Ask {names} for a synthetic review of the latest count. No edits.' if reviewing else
                  'What can we do here and where did we leave off?')
        expect = ('Reviewed ' + model.project + ' ' + model.citation[:12] if reviewing else
                  'Empty ' + model.project if model.project else 'Ordinary session')
        if managed:
            # OMP renders its first frame before its asynchronous MCP catalog is ready.
            time.sleep(managed['mcp']['startupTimeoutMs'] / 1000 + 1)
            prompt, expect = model.prompt, model.expect
        tmux('send-keys', '-l', prompt)
        time.sleep(0.3)
        tmux('send-keys', 'Enter')
        approved = False
        for _ in range(65):
            time.sleep(0.4)
            screen = tmux('capture-pane', '-p', '-S', '-120')
            if (managed and model.pending and 'Allow tool: ' + model.pending + ' ' in screen
                    and '❯ Approve' in screen):
                time.sleep(1)
                current = tmux('capture-pane', '-p')
                if 'Allow tool: ' + model.pending + ' ' in current and '❯ Approve' in current:
                    model.pending = None
                    tmux('send-keys', 'Enter')
            if (reviewing and not approved and 'Allow tool: task' in screen and model.citation in screen
                    and all(f'⟦{name}⟧' in screen for name in model.roles.values()) and '❯ Approve' in screen):
                time.sleep(1)
                tmux('send-keys', 'Enter')
                approved = True
            if model.error or (model.done and expect in screen):
                break
        if model.error or not model.done or expect not in screen:
            raise RuntimeError(model.error or 'Expected OMP answer missing')
        if reviewing and (not approved or model.children != set(model.roles)):
            raise RuntimeError('Expected exactly two approved reviewers')
        print('PASS interactive omp', model.provider, model.model, expect, sorted(model.children), flush=True)
    finally:
        tmux('kill-server', check=False)
        server.shutdown()
        server.server_close()
