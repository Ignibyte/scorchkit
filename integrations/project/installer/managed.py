"""Local launch boundary for one authenticated assignment. No authority crosses MCP."""
import base64
import json
import os
from pathlib import Path
import secrets
import shlex
import signal
import stat
import subprocess
import sys
import uuid

import capabilities
import defense
from containers import Docker
from files import CLI, LOCAL, ROOT, TEMPLATE, digest, encode, folder, project, read, require, write

PROFILES = ('build', 'recheck', 'controls', 'certificates', 'configuration', 'reports', 'provenance', 'sbom',)
PRIMARY_LIMITS = {'configuration': 16384, 'certificates': 16384, 'controls': 512 * 1024, 'recheck': 512 * 1024}
DOCUMENTS = {'workspace': 128 * 1024, 'record': 16384}
HOSTS = ('direct', 'codex', 'claude', 'omp')
EXAMPLE = 'modules/custom/example-report/fixtures/inventory.json'
OPINIONS = {'assignment_support': 'supports', 'assignment_dispute': 'disputes',
            'assignment_context': 'needs_context'}
TOOLS = {
    'assignment_support': 'Support the interpretation of the cited assessment in the displayed formal assignment.',
    'assignment_dispute': 'Record disagreement with the cited assessment and keep the question open.',
    'assignment_context': 'Record missing context for the cited assessment and keep the question open.',
    'assignment_examine': 'Evaluate the approved local evidence for the selected question once.',
    'assignment_brief': 'Read release changes, checks, cited counts, gaps and the next owner. No model call.',
    'assignment_status': 'Show the current assignment, scoped evidence, gaps and service limits.',
    'assignment_check': 'Request the preselected inventory check within the current assignment.',
    'assignment_submit': 'Return the verified receipt as this assignment’s deliverable.',
    'assignment_attest': 'Independently attest to the displayed completed review snapshot.',
    'assignment_close': 'Request completion. The service requires all replies and independent closure.',
    'assignment_pause': 'Pause this assignment and all descendants.',
    'assignment_resume': 'Resume the bound assignment if still authorized.',
}


def commands(subcommands):
    protection = subcommands.add_parser('managed', help='operate one protected release review')
    actions = protection.add_subparsers(required=True, dest='kind')
    example = actions.add_parser('example', allow_abbrev=False, help='preview a fictional first release')
    example.add_argument('--approval', help='accept the preview and open a four-question example')
    for kind in ('start', 'act', 'panel', 'show', 'audit', 'report', 'sources', 'step', 'examine', 'brief', 'config', 'mcp', 'hook'):
        parser = actions.add_parser(kind, allow_abbrev=False)
        if kind == 'start':
            parser.add_argument('--review', required=True)
            parser.add_argument('--parent', required=True)
        else:
            parser.add_argument('--authority', required=True, type=Path)
        if kind in ('start', 'act'):
            parser.add_argument('--issue', type=Path, required=kind == 'start',
                                help='new private authority file for a distinct local principal')
        if kind == 'report':
            parser.add_argument('--since', type=Path, help='previous manager authority for the same subject')
            parser.add_argument('--format', default='json', choices=['json', 'terminal', 'html'])
            parser.add_argument('--question')
            parser.add_argument('--audience', help='private SHA-256 recipient identifier')
            parser.add_argument('--until', type=int, help='expiry in Unix seconds, at most one day')
            group = parser.add_mutually_exclusive_group()
            group.add_argument('--preview', action='store_true')
            for mode in ('approve', 'export', 'withdraw'):
                group.add_argument('--' + mode, metavar='APPROVAL')
        if kind == 'sources':
            parser.add_argument('--also', type=Path, help='second manager authority for the same release and subject')
        if kind == 'panel':
            parser.add_argument('file', type=Path, help='one scoped panel event')
            parser.add_argument('--input', type=Path, required=True)
            parser.add_argument('--record', type=Path)
            parser.add_argument('--allow', choices=['controls'], required=True)
        if kind == 'act':
            parser.add_argument('file', type=Path, help='one private typed action')
        if kind in ('start', 'act', 'step', 'examine', 'panel'):
            parser.add_argument('--request-id', required=True)
        if kind in ('config', 'step', 'examine', 'brief', 'mcp'):
            parser.add_argument('--question', required=kind in ('step', 'examine'))
            parser.add_argument('--input', type=Path, required=kind in ('step', 'examine'))
            parser.add_argument('--format', choices=defense.FORMATS, required=kind == 'step')
            allowed = ['inventory_scan'] if kind == 'step' else PROFILES if kind == 'examine' else ['inventory_scan', *PROFILES]
            parser.add_argument('--allow', action='append', choices=allowed, default=[], required=kind == 'examine')
            for name in DOCUMENTS:
                parser.add_argument('--' + name, type=Path)
            parser.set_defaults(report=None)
        if kind == 'examine':
            parser.add_argument('--save-sbom', action='store_true', help='save the generated private CycloneDX file in .local')
        if kind in ('step', 'examine'):
            parser.add_argument('--parent', required=True)
        if kind in ('config', 'mcp', 'hook'):
            parser.add_argument('--host', choices=HOSTS, default='direct')
        if kind in ('mcp', 'hook'):
            parser.add_argument('--pin', help='operator-pinned SHA-256 of the trusted launcher')
        if kind == 'config':
            parser.add_argument('--install', action='store_true', help='write a new private project Codex config')
            parser.add_argument('--session-file', type=Path, help='private file holding the native session UUID')
        if kind == 'hook':
            parser.add_argument('--registration', required=True)


def private(path, limit=1024):
    path = path.absolute()
    folder(path.parent)
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1
            and not info.st_mode & 0o077, 'Select a private local authority')
    return read(path, limit)


def parse(data):
    obj = json.loads(data, object_pairs_hook=defense.unique)
    require(isinstance(obj, dict), 'Select a typed object')
    return obj


def authority(path):
    auth = parse(private(path))
    require(set(auth) == {'assignment', 'project', 'review', 'key', 'plan'}
            and all(isinstance(v, str) for v in auth.values()), 'Invalid private authority')
    return auth


class Denied(Exception):
    def __init__(self, result):
        self.result = result


def request(engine, auth, action, key=None):
    result = engine.request('managed', auth=auth, request=key or uuid.uuid4().hex, operation=action)
    if result.get('decision') != 'allowed':
        raise Denied(result)
    return result


def issue(engine, path, auth, key, action):
    recipient = action['grant'] if action['kind'] == 'delegate' else action
    require(isinstance(recipient, dict) and 'principal' not in recipient, 'Use an independent assignment')
    destination = path.absolute()
    expected = dict(project=auth['project'], review=auth['review'], plan=auth['plan'], assignment=key)
    # Keep the reservation for an ambiguous transport failure so an identical retry is possible.
    reserved = None
    if not os.path.lexists(destination):
        reserved = encode(dict(expected, key=secrets.token_hex(32)))
        write(destination, reserved, True)
    created = authority(destination)
    require(all(created[k] == v for k, v in expected.items()), 'Different authority already exists')
    recipient['principal'] = digest(created['key'].encode())
    try:
        return request(engine, auth, action, key)
    except Denied:
        if reserved and private(destination) == reserved:
            destination.unlink()
        raise


def panel_event(engine, auth, args):
    view = request(engine, auth, dict(kind='show'))['view']
    event = parse(read(args.file.absolute(), 4096))
    criterion = next((q['criterion'] for q in view['questions'] if q['criterion']['kind'] == 'controls'), None)
    require(criterion and view['role'] in ('manager', 'tenant', 'session', 'audit', 'build', 'close'),
            'Select an authorized formal question')
    documents = {}
    for name, pin, limit in [('input', 'sha256', PRIMARY_LIMITS['controls']), ('record', 'record', DOCUMENTS['record'])]:
        path = getattr(args, name)
        require(bool(path) == bool(criterion.get(pin)), 'Select the pinned control files')
        if path:
            raw = capabilities.select(path, limit, non_executable=True)
            require(raw and digest(raw) == criterion[pin], 'Control document changed')
            documents[name] = capabilities.b64(raw)
    recipients = []
    if event.get('kind') == 'open':
        roster = event.get('members')
        require(isinstance(roster, list) and 1 <= len(roster) <= 4 and all(isinstance(m, dict) for m in roster),
                'Select up to four specialists')
        recipients = [(m.get('question'), m) for m in roster]
    elif event.get('kind') == 'appoint':
        recipients = [('close', event)]
    require(not recipients or view['role'] == 'manager', 'Only the manager issues formal assignments')
    reserved = []
    try:
        for label, recipient in recipients:
            require(isinstance(label, str) and 'principal' not in recipient, 'Select distinct formal recipients')
            seat = digest(f'panel/v1:{args.request_id}:{label}'.encode())[:32]
            path = LOCAL / (seat + '.json')
            expected = dict(project=auth['project'], review=auth['review'], plan=auth['plan'], assignment=seat)
            if not os.path.lexists(path):
                data = encode(dict(expected, key=secrets.token_hex(32)))
                write(path, data, True)
                reserved.append((path, data))
            created = authority(path)
            require(all(created[k] == v for k, v in expected.items()), 'A different authority is present')
            recipient['principal'] = digest(created['key'].encode())
        action = dict(kind='panel', event=event, documents=documents)
        return request(engine, auth, action, args.request_id)
    except Denied:
        for path, data in reserved:
            if private(path) == data:
                path.unlink()
        raise


def registration(args, auth, session, pin):
    require(isinstance(session, str) and len(session) <= 36, 'Use a session UUID')
    try:
        value = uuid.UUID(session)
    except ValueError:
        raise ValueError('Use a session UUID') from None
    require(value.int and args.host != 'direct', 'Select a native session')
    return encode(dict(assignment=auth['assignment'], project=auth['project'], plan=auth['plan'],
                       review=auth['review'], host=args.host, directory=digest(os.fsencode(ROOT)),
                       session=digest(value.bytes), launcher=pin))


def config(args, auth):
    pin = digest(CLI.read_bytes())
    base = ['--host', args.host, '--authority', str(args.authority.absolute()), '--pin', pin]
    launch = ['managed', 'mcp', *base]
    if args.input:
        launch.extend(['--input', str(args.input.absolute())])
    for option in ('format', 'question'):
        value = getattr(args, option)
        if value:
            launch.extend(['--' + option, value])
    for option in DOCUMENTS:
        path = getattr(args, option)
        if path:
            launch.extend(['--' + option, str(path.absolute())])
    for grant in args.allow:
        launch.extend(['--allow', grant])
    callback = None
    if args.session_file:
        data = registration(args, auth, private(args.session_file).decode().strip(), pin)
        label = digest(data)
        path = LOCAL / ('hook-' + label + '.json')
        if not os.path.lexists(path):
            write(path, data, True)
        require(private(path) == data, 'Invalid registration')
        callback = shlex.join([str(CLI), 'managed', 'hook', *base, '--registration', label])
    spec = dict(command=str(CLI), args=launch, cwd=str(ROOT), assignment=auth['assignment'],
                host=args.host, callback=callback, trusted_hook=False,
                enforcement='service', registration='operator_required')
    if args.host == 'omp':
        # A private server per principal. Await first discovery before rendering the tool list.
        spec['omp_settings'] = {'mcp': {'shared': False, 'startupTimeoutMs': 7000}}
    if args.install:
        require(args.host == 'codex', 'Only Codex project registration is supported')
        target = folder(ROOT / '.codex', True)
        require(not target.stat().st_mode & 0o077, 'Select a private project configuration folder')
        content = '[mcp_servers.scorchkit_review]\n' + ''.join(
            k + ' = ' + json.dumps(spec[k], ensure_ascii=False) + '\n' for k in ('command', 'args', 'cwd'))
        content += 'env_vars = ["DOCKER_HOST", "TMPDIR"]\n'
        path = target / 'config.toml'
        require(len(content.encode()) <= 16384, 'Registration too large')
        ignore = target / '.gitignore'
        if not os.path.lexists(path) and not os.path.lexists(ignore):
            write(ignore, b'/config.toml\n', True)
        require(read(ignore, 4096).splitlines()[-1:] == [b'/config.toml'], 'Protect the local configuration')
        if not os.path.lexists(path):
            write(path, content.encode(), True)
        require(private(path, 16384) == content.encode(), 'Preserving existing Codex configuration')
        spec['registration'] = 'project_file_only'
    return spec


def example(engine, uid, approval):
    require(read(ROOT / EXAMPLE) == TEMPLATE[EXAMPLE], 'Example inventory changed')
    path = LOCAL / 'manager.json'
    reserved = authority(path) if os.path.lexists(path) else None
    doc = dict(schema='scorchkit.footprint/v1', project=uid, policy='rules-1',
               release='fictional-1', components=[dict(id='web')])
    op = dict(kind='preview', parent=None, input=capabilities.b64(encode(doc)))
    if approval is None:
        return engine.request('footprint', operation=op)
    saved = engine.request('footprint', operation=dict(op, kind='apply', approval=approval))
    questions = [dict(id='inventory', criterion=dict(kind='inventory_count', format='cyclone_dx',
                                                     sha256=digest(TEMPLATE[EXAMPLE])))]
    questions.extend(dict(id=k, criterion=dict(kind=k)) for k in ('tenant', 'session', 'audit'))
    plan = dict(schema='scorchkit.release-review/v1', project=uid, policy=doc['policy'], subject='web',
                revision=saved['identity'], goal='release', limit=1, seconds=3600, questions=questions)
    review = engine.request('review', operation=dict(kind='open', request=digest(encode(plan))[:32],
                                                     input=capabilities.b64(encode(plan))))
    key = reserved['assignment'] if reserved else uuid.uuid4().hex
    auth = dict(project=uid, review=review['review'], plan=review['identity'], assignment=key,
                key=private(LOCAL / 'operator.key').decode())
    return issue(engine, path, auth, key, dict(kind='start'))


def pin_state(args):
    if getattr(args, 'host', 'direct') == 'direct' or not args.pin:
        return 'absent'
    return 'launcher_verified' if args.pin == digest(CLI.read_bytes()) else 'launcher_changed'


def callback(args, engine, auth):
    require(pin_state(args) == 'launcher_verified', 'Verify the local launcher first')
    line = sys.stdin.buffer.read(65537)
    require(len(line) <= 65536, 'Invalid lifecycle observation')
    event = parse(line)
    require(event.get('cwd') == str(ROOT), 'Wrong event project')
    name = event.get('hook_event_name')
    kind = {'Stop': 'stop', 'Interrupt': 'interrupt', 'SubagentStop': 'child_stop',
            'SessionStart': 'connected', 'session_start': 'connected', 'session_shutdown': 'stop',
            'agent_end': 'stop'}.get(name)
    session, turn = event.get('session_id'), event.get('turn_id')
    require(kind and all(isinstance(v, str) and 0 < len(v) <= 128 for v in (session, turn)),
            'Incomplete lifecycle event')
    expected = registration(args, auth, session, args.pin)
    require(digest(expected) == args.registration and
            private(LOCAL / ('hook-' + args.registration + '.json')) == expected, 'Unknown registration')
    fingerprint = digest(encode([args.registration, turn]))
    request(engine, auth, dict(kind='notice', event=kind, turn=fingerprint, host=args.host),
            digest(encode([fingerprint, kind]))[:32])
    return {}


class Session(capabilities.Session):
    def __init__(self, args, uid, auth):
        self.auth = auth
        self.question = args.question
        self.profile = next((op for op in args.allow if op in PROFILES), None)
        self.input_limit = PRIMARY_LIMITS.get(self.profile, defense.MAX_INPUT)
        self.non_executable = self.profile in ('sbom', 'provenance', 'reports', 'configuration', 'certificates', 'controls', 'recheck')
        self.paths = {key: getattr(args, key) for key in DOCUMENTS}
        if self.profile:
            args.allow = []
        self.documents = self.inputs()
        self.parents = {}
        self.displayed = None
        self.panel_seen = None
        self.connected = False
        self.host = getattr(args, 'host', 'direct')
        self.adapter = pin_state(args)
        super().__init__(args, uid)

    def inputs(self):
        selected = {}
        for name, path in self.paths.items():
            if path is not None:
                selected[name] = capabilities.select(path, DOCUMENTS[name], non_executable=self.non_executable)
                require(selected[name], 'Select the approved local documents')
        return selected

    def unchanged(self):
        try:
            return super().unchanged() and self.inputs() == self.documents
        except (OSError, ValueError, defense.Refused):
            return False

    def selection(self):
        if self.profile:
            return dict(operation=self.profile, **{key: digest(data) for key, data in self.documents.items()})

    def examine(self, parent, key, save=False):
        require(self.data and self.unchanged(), 'Selected evidence unavailable or changed')
        selected = dict(operation=self.profile, parent=parent, question=self.question,
                        input=capabilities.b64(self.data),
                        **{name: capabilities.b64(data) for name, data in self.documents.items()})
        if save:
            require(self.profile == 'sbom', 'Select an SBOM generation question')
            selected['save_sbom'] = True
        reply = request(self.engine, self.auth, dict(kind='examine', selected=selected), key)
        document = reply.pop('document', None)
        if document is not None:
            data = base64.b64decode(document, validate=True)
            expected = next(q['assessment']['output'] for q in reply['view']['questions'] if q['id'] == self.question)
            require(save and len(data) <= defense.MAX_INPUT and digest(data) == expected,
                    'Check generated document identity')
            path = LOCAL / (expected + '.cdx.json')
            if os.path.lexists(path):
                require(private(path, defense.MAX_INPUT) == data, 'Refusing to replace private output')
            else:
                write(path, data, True)
            reply['saved'] = expected
        return reply

    def dispatch(self, operation):
        return request(self.engine, self.auth, dict(kind='worker', operation=operation),
                       operation['request'])

    def step(self, parent, key):
        work = dict(review=self.auth['review'], parent=parent, question=self.question,
                    assignment=self.auth['assignment'])
        return self.perform('inventory_scan', key, work)

    def observe_start(self):
        try:
            with project('managed-request') as (_, uid):
                require(uid == self.engine.uid, 'Project changed')
                request(self.engine, self.auth, dict(kind='notice', host=self.host, event='connected',
                        turn=digest(encode([self.host, self.context['session']]))))
                self.connected = True
        except (Denied, ValueError, KeyError, OSError, subprocess.SubprocessError):
            self.connected = False

    def status(self):
        result = request(self.engine, self.auth, dict(kind='show'))
        result['adapter'] = dict(host=self.host, state=self.adapter, trusted_hook=False, observed=self.connected)
        return result

    def brief(self):
        current = self.refresh()
        context = dict(self.context)
        gap = None
        if not current.get('binding'):
            gap = 'context_changed'
        elif not self.unchanged():
            gap = 'input_changed'
            context['inventory'] = None
        result = request(self.engine, self.auth, dict(kind='brief', question=self.question, context=context, gap=gap,
                                                      selection=self.selection()))
        result['client'] = dict(adapter=self.host, pin=self.adapter, connected=self.connected,
                                daybreak_blue='unverified', provider_request=False)
        return result

    def discover(self):
        try:
            with project('managed-request') as (_, uid):
                require(uid == self.engine.uid, 'Project changed')
                result = self.status()
                view = result['view']
                self.refresh()
                names = ['assignment_status', 'assignment_pause', 'assignment_resume']
                if (self.question and 'inventory_scan' in self.context['grants']
                        and view['can_check'] and 'inventory_scan' in self.initial['callable']
                        and not self.invalid and self.unchanged()
                        and any(q['id'] == self.question and q['reason'] == 'ready' and
                                q['criterion']['kind'] == 'inventory_count' and
                                q['criterion'].get('sha256') == self.context['inventory'] and
                                q['criterion'].get('format') == self.context['format']
                                for q in view['questions'])):
                    names.append('assignment_check')
                panel = view.get('panel') or {}
                own = panel.get('own')
                own_check = not (panel and view['role'] == 'manager' and self.profile == 'controls'
                                 and self.question not in panel.get('excluded', []))
                if self.profile and own_check and view['can_check'] and self.data and self.unchanged():
                    q = next((q for q in view['questions'] if q['id'] == self.question), {})
                    pins = q.get('criterion', {})
                    if (q.get('reason') == 'ready' and pins.get('kind') == self.profile
                            and pins.get('sha256') == digest(self.data)
                            and all(pins.get(key) == self.selection().get(key) for key in DOCUMENTS)):
                        names.append('assignment_examine')
                if view['role'] == 'close':
                    names.append('assignment_attest')
                if own and self.profile == 'controls' and own['question'] == self.question:
                    if not view['reply'] and not own['gap'] and self.data and self.unchanged():
                        pins = view['questions'][0]['criterion']
                        if pins['sha256'] == digest(self.data) and pins.get('record') == self.selection().get('record'):
                            names.extend(OPINIONS)
                elif not own and self.question and view['role'] in ('manager', 'build', 'evidence', 'config', 'tenant', 'session', 'audit'):
                    names.append('assignment_submit')
                if view['role'] == 'manager':
                    names.extend(['assignment_brief', 'assignment_close'])
        except (Denied, ValueError, KeyError, OSError, subprocess.SubprocessError):
            names = []
        return dict(tools=defense.tools_for(names, TOOLS, read_only=False),
                    _meta={'scorchkit/enforcement': dict(bound=bool(names), enforcement='service',
                           adapter=self.adapter, trusted_hook=False)})

    def call(self, name, rid):
        key = digest(encode([self.context['session'], name, rid]))[:32]
        try:
            with project('managed-request') as (_, uid):
                require(uid == self.engine.uid, 'Project changed')
                status = self.status()
                view = status['view']
                if name == 'assignment_status':
                    answer = status
                    self.displayed = view['closing_digest']
                    own = (view.get('panel') or {}).get('own')
                    if own and view['questions'][0]['assessment']:
                        self.panel_seen = (own['assignment'], view['questions'][0]['assessment']['citation'])
                elif name in OPINIONS:
                    require(self.panel_seen and self.unchanged(), 'Read the current assigned assessment first')
                    assignment, citation = self.panel_seen
                    event = dict(kind='opinion', assignment=assignment, citation=citation, opinion=OPINIONS[name])
                    docs = dict(input=capabilities.b64(self.data),
                                **{k: capabilities.b64(v) for k, v in self.documents.items()})
                    answer = request(self.engine, self.auth, dict(kind='panel', event=event, documents=docs), key)
                elif name == 'assignment_brief':
                    answer = self.brief()
                elif name == 'assignment_examine':
                    answer = self.examine(self.parents.setdefault(key, view['head']), key)
                elif name == 'assignment_check':
                    answer = self.step(self.parents.setdefault(key, view['head']), key)
                    if view['role'] == 'manager' and 'result' in answer:
                        answer['brief'] = self.brief()['brief']
                else:
                    action = dict(kind=name.removeprefix('assignment_'))
                    if name == 'assignment_submit':
                        row = next((q for q in view['questions'] if q['id'] == self.question), {})
                        proof = row.get('proof') or {}
                        action.update(question=self.question, worker=proof.get('request', ''),
                                      citation=proof.get('citation', ''))
                    if name == 'assignment_attest':
                        action['digest'] = self.displayed or ''
                    answer = request(self.engine, self.auth, action, key)
        except Denied as denial:
            answer = denial.result
        except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError):
            raise defense.Refused('Assignment unavailable') from None
        return answer, dict(request=key, decision=answer.get('decision'))


def evidence_report(engine, auth, args):
    selection = (args.question, args.audience, args.until)
    share = None
    mode = next((k for k in ('preview', 'approve', 'export', 'withdraw') if getattr(args, k) is not None
                 and getattr(args, k) is not False), None)
    if mode:
        require(not args.since and (mode == 'export' or args.format == 'json'), 'Choose one disclosure action')
        share = dict(mode=mode, operator=private(LOCAL / 'operator.key').decode())
        if mode != 'preview':
            share['approval'] = getattr(args, mode)
        if mode != 'withdraw':
            require(all(selection), 'Supply question, audience and expiry')
            share['selection'] = dict(question=args.question, audience=args.audience, until=args.until)
    if not mode or mode == 'withdraw':
        require(all(x is None for x in selection), 'Specify a disclosure action with a selection')
    query = dict(kind='report', format=args.format, since=authority(args.since) if args.since else None, share=share)
    try:
        answer = request(engine, auth, query)
    except Denied as rejected:
        raise ValueError('Report withheld (' + rejected.result['reason'] + ')') from None
    if 'display' in answer:
        sys.stdout.buffer.write(answer['display'].encode('utf-8'))
        return None
    return answer['disclosure']


def run(args):
    try:
        exclusive = args.kind in ('hook', 'example') or getattr(args, 'install', False)
        with project('managed-' + args.kind if exclusive else 'managed-request') as (_, uid):
            engine = Docker(uid)
            if args.kind == 'example':
                return example(engine, uid, args.approval)
            if args.kind == 'start':
                auth = dict(project=uid, review=args.review, plan=args.parent,
                            assignment=args.request_id, key=private(LOCAL / 'operator.key').decode())
                return issue(engine, args.issue, auth, args.request_id, dict(kind='start'))
            auth = authority(args.authority)
            if args.kind == 'report':
                return evidence_report(engine, auth, args)
            if args.kind == 'panel':
                return panel_event(engine, auth, args)
            if hasattr(args, 'allow'):
                require(len(args.allow) <= 1, 'Select one managed check')
                inspect = any(op in PROFILES for op in args.allow)
                require(inspect or not any(getattr(args, name) for name in DOCUMENTS), 'Grant document review')
                if inspect:
                    require(args.input and args.question and not args.format, 'Use one selected question and input')
                    if args.allow == ['provenance']:
                        require(args.workspace is None, 'Unexpected release selection')
                    if args.allow == ['sbom']:
                        require(args.record is None, 'Unexpected SBOM selection')
                    status = request(engine, auth, dict(kind='show'))['view']
                    selected = next((q['criterion'] for q in status['questions']
                                     if q['id'] == args.question and q['criterion']['kind'] == args.allow[0]), None)
                    role = {'reports': 'evidence', 'recheck': 'evidence', 'configuration': 'config', 'certificates': 'config'}.get(args.allow[0], 'build')
                    if args.allow == ['controls'] and selected:
                        role = selected['control'].lower()
                    require(status['role'] in ('manager', role) and selected and
                            all(getattr(args, key) is None or selected.get(key) for key in DOCUMENTS),
                            'Select matching assigned evidence')
            if args.kind == 'config':
                request(engine, auth, dict(kind='show'))
                return config(args, auth)
            if args.kind == 'hook':
                return callback(args, engine, auth)
            if args.kind == 'act':
                action = parse(read(args.file.absolute(), 4096))
                require(action.get('kind') not in ('start', 'worker', 'brief', 'examine', 'sources', 'panel', 'report'), 'Use the matching managed command')
                grant = action.get('kind') in ('delegate', 'reassign')
                require(grant == bool(args.issue), 'Select one private output for a new assignment')
                if grant:
                    request(engine, auth, dict(kind='show'))
                    return issue(engine, args.issue, auth, args.request_id, action)
                return request(engine, auth, action, args.request_id)
            if args.kind == 'sources':
                if args.also and request(engine, auth, dict(kind='show'))['view']['role'] != 'manager':
                    return request(engine, auth, dict(kind='sources'))
                other = authority(args.also) if args.also else None
                return request(engine, auth, dict(kind='sources', other=other))
            if args.kind in ('show', 'audit'):
                return request(engine, auth, dict(kind=args.kind))
            scope = request(engine, auth, dict(kind='show'))
            if args.kind == 'brief' and scope['view']['role'] != 'manager':
                return request(engine, auth, dict(kind='brief'))
            session = Session(args, uid, auth)
            if args.kind == 'brief':
                return session.brief()
            if args.kind == 'examine':
                return session.examine(args.parent, args.request_id, args.save_sbom)
            if args.kind == 'step':
                answer = session.step(args.parent, args.request_id)
                if 'result' not in answer:
                    raise Denied(answer)
                return answer
        signal.alarm(3600)
        defense.serve(None, None, None, None, session=session)
    except Denied as denial:
        return denial.result
    except (defense.Refused, RecursionError):
        raise ValueError('Check local managed session and inputs') from None
