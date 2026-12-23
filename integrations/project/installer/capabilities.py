"""Bind the existing offline checker to an operator-selected project session."""
import base64
import json
from pathlib import Path
import re
import signal
import subprocess
import sys
import time
import uuid

import defense
from containers import Docker
from files import RELEASE, digest, encode, project, require


TOOLS = dict(defense.TOOL_NAMES, worker_inventory='Count installed packages in the pinned worker image.')
# Red Team catalog (TICKET-114). These are grantable but never packaged and never
# callable: the runtime always reports a gap for them, so they stay out of TOOLS
# and the `callable <= TOOLS` invariant below holds.
OFFENSIVE = ('recon_surface', 'service_fingerprint', 'validate_candidate',
             'credential_probe', 'exploit_attempt')
COMMANDS = {'capabilities': 'show project prerequisites and eligible checks',
            'defense-mcp': 'serve authorized local checks over stdio',
            'defense-run': 'run one granted operation and retain its receipt',
            'defense-history': 'read the most recent project worker attempts',
            'recon': 'run engine-authorized reconnaissance against an engagement target',
            'web': 'send one engine-authorized HTTP request to an engagement target',
            'red-mcp': 'serve engine-gated offensive tools over MCP stdio for an agent',
            'recon-history': 'read the attested reconnaissance ledger'}


def b64(data):
    return base64.b64encode(data).decode('ascii')


def commands(subcommands):
    for name, description in COMMANDS.items():
        parser = subcommands.add_parser(name, help=description, allow_abbrev=False)
        if name == 'defense-history':
            parser.add_argument('--before', type=int, help='read the preceding page before this ordinal')
            continue
        if name == 'recon-history':
            continue
        if name == 'red-mcp':
            parser.add_argument('--engagement', type=Path, required=True,
                                help='engagement scope JSON bounding the whole session')
            parser.add_argument('--network', required=True, help='authorized range network')
            parser.add_argument('--observe', type=Path, default=None,
                                help='observability session directory; append a JSONL audit of every tool call')
            continue
        if name == 'web':
            parser.add_argument('--engagement', type=Path, required=True,
                                help='engagement scope JSON; its target is forced as the request host')
            parser.add_argument('--network', required=True, help='authorized range network')
            parser.add_argument('--request', type=Path, required=True,
                                help='JSON request spec: method, port, path, headers?, body?')
            parser.add_argument('--effect', choices=['validate', 'exploit'], default='validate',
                                help='validate (intrusive) or exploit')
            continue
        if name == 'recon':
            parser.add_argument('--engagement', type=Path, required=True,
                                help='engagement scope JSON; its target is the authorized subject')
            parser.add_argument('--network', required=True,
                                help='authorized range network the disposable worker joins')
            parser.add_argument('--ports', required=True,
                                help='bounded TCP port spec, e.g. 80,443,8000-8100')
            parser.add_argument('--fingerprint', action='store_true',
                                help='read a bounded banner (service_fingerprint) instead of connect-only')
            continue
        if name == 'defense-run':
            parser.add_argument('name', choices=list(TOOLS))
            parser.add_argument('--request-id', help='32 lowercase hex digits for an intentional retry')
        parser.add_argument('--input', type=Path, help='inventory selected for this session')
        parser.add_argument('--format', choices=defense.FORMATS)
        parser.add_argument('--report', type=Path, help='reference report to compare')
        parser.add_argument('--allow', choices=[*TOOLS, *OFFENSIVE], action='append', default=[],
                            help='grant one operation for this session, repeat as needed')
        parser.add_argument('--engagement', type=Path,
                            help='engagement scope JSON authorizing offensive operations')


def engagement(path):
    """Read the operator's inert engagement-scope JSON. The runtime's fail-closed
    policy kernel validates and authorizes it; this only bounds and parses it."""
    if path is None:
        return None
    absolute = path.absolute()
    require(absolute.parent.resolve(strict=True) == absolute.parent, 'Use a physical engagement path')
    raw = absolute.read_bytes()
    require(0 < len(raw) <= (1 << 16), 'Engagement scope is empty or too large')
    spec = json.loads(raw)
    require(isinstance(spec, dict), 'Engagement scope must be a JSON object')
    return spec


def select(path, limit, *, non_executable=False):
    if path is None:
        return None
    absolute = path.absolute()
    try:
        require(absolute.parent.resolve(strict=True) == absolute.parent, 'Use a physical input path')
        return defense.selected(absolute, limit, non_executable=non_executable)
    except FileNotFoundError:
        return None


class Session:
    non_executable = False
    input_limit = defense.MAX_INPUT

    def __init__(self, args, uid):
        self.engine = Docker(uid)
        defense.DOCKER = self.engine.binary
        defense.IMAGE = RELEASE['worker']
        self.env = defense.local_engine()
        require(self.env['DOCKER_HOST'] == self.engine.env['DOCKER_HOST'], 'Docker context changed')
        self.input_path, self.report_path = args.input, args.report
        self.data = select(args.input, self.input_limit, non_executable=self.non_executable)
        self.saved = select(args.report, defense.MAX_REPORT)
        self.context = dict(session=uuid.uuid4().hex, image=defense.IMAGE, grants=sorted(set(args.allow)),
                            format=args.format, inventory=digest(self.data) if self.data else None,
                            report=digest(self.saved) if self.saved else None,
                            engagement=engagement(getattr(args, 'engagement', None)))
        self.binding = None
        self.invalid = []
        self.verified = {}
        self.initial = self.refresh()

    def refresh(self):
        if not self.invalid:
            try:
                actual = self.engine.run('image', 'inspect', '--format', '{{.Id}} {{.Os}}/{{.Architecture}}',
                                         defense.IMAGE, optional=True).decode().strip()
                present = RELEASE['platform'] == 'linux/arm64' and actual == defense.IMAGE + ' linux/arm64'
                self.context['present'] = present
                result = self.engine.request('capabilities', context=self.context)
                require(set(result['callable']) <= TOOLS.keys(), 'Unknown operation')
                if self.binding is None:
                    self.binding = result['binding']
                if self.binding == result['binding']:
                    return result
                self.invalid = ['context_changed']
                if not result['worker_available']:
                    self.invalid.append('worker_unavailable')
            except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError):
                self.invalid = ['service_unavailable']
        self.verified.clear()
        return dict(schema='scorchkit.capabilities/v1', project=self.engine.uid,
                    session=self.context['session'], image=defense.IMAGE, binding=None,
                    operations=[], callable=[], gaps=self.invalid, restart_required=True)

    def describe(self, result, tools):
        result['advertised'] = [tool['name'] for tool in tools]
        for row in result['operations']:
            name = row['name']
            row['advertised'] = name in result['advertised']
            row['last_verified_run'] = self.verified.get(name)
        return result

    def discover(self):
        try:
            with project('capabilities') as (_, uid):
                require(uid == self.engine.uid, 'Project changed')
                if not self.unchanged():
                    self.invalid = ['input_changed']
                result = self.refresh()
        except (ValueError, KeyError, TypeError, OSError):
            self.invalid = self.invalid or ['project_unavailable']
            result = self.refresh()
        tools = defense.tools_for(result['callable'], TOOLS, read_only=False)
        return dict(tools=tools, _meta={'scorchkit/capabilities': self.describe(result, tools)})

    def unchanged(self):
        try:
            return (select(self.input_path, self.input_limit, non_executable=self.non_executable) == self.data and
                    select(self.report_path, defense.MAX_REPORT) == self.saved)
        except (OSError, ValueError, defense.Refused):
            return False

    def collect(self, name):
        if not self.unchanged():
            return dict(kind='failed', reason='input_changed')
        if name == 'worker_inventory':
            return dict(kind='worker', packages=b64(defense.worker_packages(self.env)))
        evidence = defense.measure(name, self.context['format'], self.data, self.saved, self.env)
        return dict(kind='application', input=b64(self.data), evidence=evidence,
                    document=b64(self.saved) if name == 'report_verify' else None)

    def dispatch(self, operation):
        return self.engine.request('worker', operation=operation)

    def observe_start(self):
        # Standalone project inventory sessions have no managed assignment.
        pass

    def perform(self, name, request, work=None):
        require(re.fullmatch('[0-9a-f]{32}', request), 'Use a 32-digit lowercase hex request ID')
        current = self.refresh()
        require(current.get('binding'), 'Session unavailable. Restart the client')
        key = dict(request=request, binding=self.binding)
        response = self.dispatch(dict(
            kind='begin', name=name, context=self.context, work=work, **key))
        if response['replay'] and not self.unchanged():
            self.invalid = ['input_changed']
            raise defense.Refused('Selected input changed')
        if not response['replay'] and response['receipt']['outcome'] is None:
            defense.require(name in current['callable'], 'Check unavailable')
            defense.audit(name, 'requested')
            try:
                payload = self.collect(name)
            except defense.InvalidInventory:
                payload = dict(kind='failed', reason='invalid_inventory')
            except defense.Mismatch:
                payload = dict(kind='failed', reason='report_mismatch')
            except (ValueError, TypeError, KeyError, RecursionError):
                payload = dict(kind='failed', reason='invalid_result')
            except (defense.Refused, OSError, subprocess.SubprocessError):
                payload = dict(kind='failed', reason='check_unavailable')
            except KeyboardInterrupt:
                self.dispatch(dict(kind='finish', **key,
                    result=dict(kind='failed', reason='interrupted')))
                raise
            # Validate the context even on negative comparisons.
            if name not in self.refresh()['callable']:
                payload = dict(kind='failed', reason='context_changed')
            elif not self.unchanged():
                self.invalid = ['input_changed']
                payload = dict(kind='failed', reason='input_changed')
            response = self.dispatch(dict(kind='finish', result=payload, **key))
            defense.audit(name, response['receipt']['outcome']['state'])
        row = response['receipt']
        require(row['attempt']['request'] == request and row['attempt']['scope']['name'] == name,
                'Worker receipt mismatch')
        outcome = row['outcome']
        if outcome and outcome['state'] == 'completed':
            proof = outcome['evidence']
            response['result'] = defense.presentation(name, proof)
            if not response['replay']:
                self.verified[name] = dict(citation=proof['citation'], binding=self.binding,
                                           time=outcome['finished'], request=request)
        return response

    def call(self, name, rid):
        request = digest(encode([self.context['session'], name, rid]))[:32]
        try:
            with project('defense-' + name) as (_, uid):
                require(uid == self.engine.uid, 'Project changed')
                response = self.perform(name, request)
                if 'result' not in response:
                    reason = (response['receipt']['outcome'] or {}).get('reason')
                    error = {'report_mismatch': defense.Mismatch,
                             'invalid_inventory': defense.InvalidInventory}.get(reason, defense.Refused)
                    raise error('Check unavailable')
                return response['result'], dict(response['receipt'], replay=response['replay'])
        except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError):
            self.invalid = self.invalid or ['project_unavailable']
            raise defense.Refused('Check unavailable') from None


class Incomplete(Exception):
    """Leave the exclusive project scope as a failed call but preserve its receipt."""


class RedSession:
    """Engine-authority offensive session. Every operation asks the engine to
    authorize the engagement's own concrete target before any worker is launched,
    and the target the worker acts on is taken only from the engagement — the
    caller (CLI or agent) can never widen or redirect it. Each run is recorded in
    the attested ledger, where the engine re-derives authorization once more."""

    def __init__(self, uid, spec, network):
        self.engine = Docker(uid)
        defense.DOCKER = self.engine.binary
        defense.IMAGE = RELEASE['worker']
        self.env = defense.local_engine()
        require(self.env['DOCKER_HOST'] == self.engine.env['DOCKER_HOST'], 'Docker context changed')
        require(isinstance(spec, dict), 'An engagement scope is required')
        self.target = spec.get('target')
        require(isinstance(self.target, str) and self.target, 'The engagement must name a concrete target')
        self.uid, self.spec, self.network = uid, spec, network

    def _present(self):
        actual = self.engine.run('image', 'inspect', '--format', '{{.Id}} {{.Os}}/{{.Architecture}}',
                                 defense.IMAGE, optional=True).decode().strip()
        return RELEASE['platform'] == 'linux/arm64' and actual == defense.IMAGE + ' linux/arm64'

    def _authorize(self, op):
        context = dict(session=uuid.uuid4().hex, image=defense.IMAGE, present=self._present(), grants=[op],
                       format=None, inventory=None, report=None, engagement=self.spec)
        result = self.engine.request('capabilities', context=context)
        row = next((o for o in result['operations'] if o['name'] == op), None)
        require(row is not None, 'Unknown operation ' + op)
        require(row['allowed'], 'The engine did not authorize ' + op + ': ' +
                (', '.join(row['gaps']) or 'denied'))
        return result['binding']

    def _record(self, op, binding, facts):
        record = self.engine.request('recon', request=uuid.uuid4().hex, engagement=self.spec,
                                     operation=op, binding=binding, facts=facts)
        return dict(ordinal=record['ordinal'], checksum=record['checksum'])

    def recon(self, ports, fingerprint=False):
        op = 'service_fingerprint' if fingerprint else 'recon_surface'
        binding = self._authorize(op)
        facts = defense.sweep(self.network, self.target, ports, fingerprint, self.env)
        return dict(schema='scorchkit.recon/v1', project=self.uid, operation=op, target=self.target,
                    authorized=True, facts=facts, ledger=self._record(op, binding, facts))

    def web(self, req, effect='validate'):
        require(isinstance(req, dict), 'A request spec is required')
        op = 'exploit_attempt' if effect == 'exploit' else 'validate_candidate'
        binding = self._authorize(op)
        response = defense.fetch(self.network, dict(req, host=self.target), self.env)
        facts = dict(request=dict(method=req.get('method'), port=req.get('port'), path=req.get('path')),
                     status=response['status'], body_bytes=response['body_bytes'],
                     body_sha256=response['body_sha256'])
        return dict(schema='scorchkit.web/v1', project=self.uid, operation=op, target=self.target,
                    authorized=True, response=response, ledger=self._record(op, binding, facts))


def recon_run(args, uid):
    return RedSession(uid, engagement(args.engagement), args.network).recon(args.ports, args.fingerprint)


def web_run(args, uid):
    return RedSession(uid, engagement(args.engagement), args.network).web(engagement(args.request), args.effect)


RED_TOOLS = [
    dict(name='recon', description='TCP connect reconnaissance of the engagement target. '
         "ports is a bounded spec like '1-1024' or '80,443,3000'; fingerprint reads banners.",
         inputSchema=dict(type='object', additionalProperties=False, required=['ports'],
                          properties=dict(ports=dict(type='string'), fingerprint=dict(type='boolean'))),
         annotations=dict(readOnlyHint=False, openWorldHint=False)),
    dict(name='web_request', description='Send ONE HTTP request to the engagement target (the host is '
         'fixed to the authorized target). effect is "validate" (intrusive) or "exploit".',
         inputSchema=dict(type='object', additionalProperties=False, required=['method', 'port', 'path'],
                          properties=dict(method=dict(type='string'), port=dict(type='integer'),
                                          path=dict(type='string'), headers=dict(type='object'),
                                          body=dict(type='string'),
                                          effect=dict(type='string', enum=['validate', 'exploit']))),
         annotations=dict(readOnlyHint=False, openWorldHint=False)),
]


def red_call(session, name, arguments):
    if name == 'recon':
        return session.recon(arguments['ports'], bool(arguments.get('fingerprint', False)))
    if name == 'web_request':
        args = dict(arguments)
        effect = args.pop('effect', 'validate')
        return session.web(args, effect)
    raise defense.Refused('Unknown tool')


def audit_request(name, arguments):
    # A sanitized view of the attempted call for the observability log: no raw
    # request bodies or response secrets, only shapes and digests (like the ledger).
    if name == 'recon':
        fingerprint = bool(arguments.get('fingerprint', False))
        return dict(tool=name, ports=str(arguments.get('ports')), fingerprint=fingerprint,
                    intended='service_fingerprint' if fingerprint else 'recon_surface')
    if name == 'web_request':
        body = arguments.get('body') or ''
        body = body.encode() if isinstance(body, str) else bytes(body)
        effect = arguments.get('effect', 'validate')
        return dict(tool=name, method=arguments.get('method'), port=arguments.get('port'),
                    path=arguments.get('path'), effect=effect, body_bytes=len(body),
                    body_sha256=digest(body),
                    intended='exploit_attempt' if effect == 'exploit' else 'validate_candidate')
    return dict(tool=name)


def red_serve(session, observe=None):
    # Minimal MCP stdio server exposing the red tools to an agent (OMP). Each
    # call still passes through the engine authorization and the attested ledger.
    observe = observe or (lambda entry: None)
    phase = 'new'
    for _ in range(4096):
        line = sys.stdin.buffer.readline(65537)
        if not line:
            return
        try:
            req = json.loads(line.decode('utf-8'))
        except ValueError:
            defense.send(None, error=(-32700, 'Invalid JSON'))
            continue
        if not isinstance(req, dict) or req.get('jsonrpc') != '2.0' or not isinstance(req.get('method'), str):
            defense.send(None, error=(-32600, 'Invalid request'))
            continue
        method, rid, params = req['method'], req.get('id'), req.get('params', {})
        if 'id' not in req:
            if method == 'notifications/initialized':
                phase = 'ready'
            continue
        if method == 'ping':
            defense.send(rid, {})
        elif method == 'initialize':
            defense.send(rid, dict(protocolVersion='2025-06-18', capabilities=dict(tools={}),
                                   serverInfo=dict(name='scorchkit-red', version='0.1.0')))
            phase = 'starting'
        elif phase == 'new':
            defense.send(rid, error=(-32600, 'Initialize first'))
        elif method == 'tools/list':
            defense.send(rid, dict(tools=RED_TOOLS))
        elif method == 'tools/call':
            name = params.get('name')
            arguments = params.get('arguments', {})
            if name not in (t['name'] for t in RED_TOOLS) or not isinstance(arguments, dict):
                defense.send(rid, error=(-32602, 'Unknown tool or arguments'))
                continue
            entry = audit_request(name, arguments)
            started = time.monotonic()
            try:
                answer = red_call(session, name, arguments)
                entry.update(outcome='allowed', operation=answer.get('operation'),
                             ledger=answer.get('ledger', {}).get('ordinal'),
                             status=answer.get('response', {}).get('status'))
                defense.send(rid, dict(content=[dict(type='text', text=defense.encoded(answer))],
                                       structuredContent=answer, isError=False))
            except (defense.Refused, ValueError, OSError, KeyError, TypeError,
                    subprocess.SubprocessError) as error:
                if isinstance(error, (defense.Refused, ValueError)):
                    reason = str(error)
                    # Engine authorization refusals (default-deny) are 'denied';
                    # other validation failures are 'rejected'; the rest are 'error'.
                    outcome = 'denied' if 'did not authorize' in reason else 'rejected'
                else:
                    reason, outcome = 'tool failed', 'error'
                entry.update(outcome=outcome, reason=reason)
                defense.send(rid, dict(content=[dict(type='text', text=reason)], isError=True))
            entry.update(ts=int(time.time()), duration_ms=int((time.monotonic() - started) * 1000),
                         engagement=session.spec.get('name'), target=session.target)
            observe(entry)
        else:
            defense.send(rid, error=(-32601, 'Unknown method'))


def red_mcp_run(args, uid):
    session = RedSession(uid, engagement(args.engagement), args.network)
    observe = None
    if getattr(args, 'observe', None) is not None:
        directory = Path(args.observe)
        directory.mkdir(parents=True, exist_ok=True)
        log = directory / 'red-mcp-calls.jsonl'

        def observe(entry, _path=log):
            with _path.open('a', encoding='utf-8') as handle:
                handle.write(json.dumps(entry, sort_keys=True) + '\n')

    signal.alarm(3600)
    red_serve(session, observe)


def run(args):
    try:
        with project(args.action) as (_, uid):
            if args.action == 'defense-history':
                return Docker(uid).request('worker', operation=dict(kind='history', before=args.before))
            if args.action == 'recon-history':
                return Docker(uid).request('recon_history')
            if args.action == 'recon':
                return recon_run(args, uid)
            if args.action == 'web':
                return web_run(args, uid)
            if args.action == 'red-mcp':
                return red_mcp_run(args, uid)
            session = Session(args, uid)
            if args.action == 'defense-run':
                request = uuid.uuid4().hex if args.request_id is None else args.request_id
                response = session.perform(args.name, request)
                if 'result' not in response:
                    raise Incomplete
                return response
        if args.action == 'capabilities':
            return session.describe(session.initial, [])
        signal.alarm(3600)
        defense.serve(None, None, None, None, session=session)
    except Incomplete:
        return response
    except defense.Refused as exc:
        raise ValueError(str(exc)) from None


def review_commands(commands):
    reviews = commands.add_parser('review', help='manage a release review')
    actions = reviews.add_subparsers(required=True, dest='kind')
    actions.add_parser('list', allow_abbrev=False)
    for name in ('open', 'show', 'pause', 'resume', 'step', 'link'):
        parser = actions.add_parser(name, allow_abbrev=False)
        if name == 'open':
            parser.add_argument('plan', type=Path)
        else:
            parser.add_argument('--review', required=True)
        if name == 'show':
            continue
        parser.add_argument('--request-id', required=True)
        if name != 'open':
            parser.add_argument('--parent', required=True)
        if name in ('step', 'link'):
            parser.add_argument('--question', required=True)
        if name == 'step':
            parser.add_argument('--input', required=True, type=Path)
            parser.add_argument('--format', required=True, choices=defense.FORMATS)
            parser.add_argument('--allow', action='append', choices=['inventory_scan'], default=[])
            parser.set_defaults(report=None)
        if name == 'link':
            parser.add_argument('--worker', required=True, help='original independent worker request')


def review(args):
    try:
        with project('review-' + args.kind) as (_, uid):
            if args.kind == 'list':
                return Docker(uid).request('review', operation=dict(kind='list'))
            if args.kind == 'step':
                session = Session(args, uid)
                work = dict(review=args.review, parent=args.parent, question=args.question)
                response = session.perform('inventory_scan', args.request_id, work)
                response['view'] = session.engine.request('review', operation=dict(kind='show', review=args.review))
                if 'result' not in response:
                    raise Incomplete
                return response
            operation = dict(kind=args.kind)
            if args.kind != 'show':
                operation['request'] = args.request_id
            if args.kind == 'open':
                data = select(args.plan, 16384)
                require(data, 'Select a review plan')
                operation['input'] = b64(data)
            else:
                operation['review'] = args.review
                if args.kind != 'show':
                    operation['parent'] = args.parent
                if args.kind == 'link':
                    operation.update(question=args.question, worker=args.worker)
            return Docker(uid).request('review', operation=operation)
    except Incomplete:
        return response
    except defense.Refused as exc:
        raise ValueError(str(exc)) from None
