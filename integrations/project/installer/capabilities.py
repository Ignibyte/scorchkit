"""Bind the existing offline checker to an operator-selected project session."""
import base64
from pathlib import Path
import re
import signal
import subprocess
import uuid

import defense
from containers import Docker
from files import RELEASE, digest, encode, project, require


TOOLS = dict(defense.TOOL_NAMES, worker_inventory='Count installed packages in the pinned worker image.')
COMMANDS = {'capabilities': 'show project prerequisites and eligible checks',
            'defense-mcp': 'serve authorized local checks over stdio',
            'defense-run': 'run one granted operation and retain its receipt',
            'defense-history': 'read the most recent project worker attempts'}


def b64(data):
    return base64.b64encode(data).decode('ascii')


def commands(subcommands):
    for name, description in COMMANDS.items():
        parser = subcommands.add_parser(name, help=description, allow_abbrev=False)
        if name == 'defense-history':
            parser.add_argument('--before', type=int, help='read the preceding page before this ordinal')
            continue
        if name == 'defense-run':
            parser.add_argument('name', choices=list(TOOLS))
            parser.add_argument('--request-id', help='32 lowercase hex digits for an intentional retry')
        parser.add_argument('--input', type=Path, help='inventory selected for this session')
        parser.add_argument('--format', choices=defense.FORMATS)
        parser.add_argument('--report', type=Path, help='reference report to compare')
        parser.add_argument('--allow', choices=list(TOOLS), action='append', default=[],
                            help='grant one operation for this session, repeat as needed')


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
                            report=digest(self.saved) if self.saved else None)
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


def run(args):
    try:
        with project(args.action) as (_, uid):
            if args.action == 'defense-history':
                return Docker(uid).request('worker', operation=dict(kind='history', before=args.before))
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
