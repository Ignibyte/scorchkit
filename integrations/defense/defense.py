#!/usr/bin/python3 -I
"""Private, single-inventory defense client. Install with install.py before use."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import signal
import stat
import subprocess
import sys
import tempfile

# Bound by the local installer, never supplied by a project or MCP request.
IMAGE = None
DOCKER = None
FORMATS = ('cargo_lock', 'npm_lock', 'cyclone_dx', 'spdx')
MAX_REPORT = 16384
MAX_INPUT = 1 << 20
TOOL_NAMES = {
    'inventory_scan': 'Measure package and metadata totals in the selected local inventory.',
    'inventory_review': 'Review missing version and fingerprint declarations. Return a cited summary.',
    'report_verify': 'Compare the operator-selected saved report with a fresh local measurement.',
}


class Refused(Exception):
    """Only fixed messages from this type are safe to return."""


class Mismatch(Refused):
    """A successful measurement differed from the supplied report."""


class InvalidInventory(Refused):
    """The selected input did not meet the inventory contract."""


def require(condition, reason):
    if not condition:
        raise Refused(reason)


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)


def audit(operation, state):
    print(encoded(dict(component='scorchkit-defense', operation=operation, state=state)),
          file=sys.stderr, flush=True)


def selected(path, limit, *, non_executable=False):
    before = os.lstat(path)
    require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= limit,
            'Select a nonempty regular file within the size limit.')
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), 'rb') as stream:
        opened = os.fstat(stream.fileno())
        require(os.path.samestat(before, opened) and stat.S_ISREG(opened.st_mode),
                'File selection changed.')
        if non_executable:
            require(not opened.st_mode & 0o111, 'Select non-executable inventory data.')
        data = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
        if non_executable:
            require(not after.st_mode & 0o111, 'File permissions changed.')
        require(len(data) == before.st_size == after.st_size and
                before.st_mtime_ns == after.st_mtime_ns, 'File changed during selection.')
        return data


def save(path, data):
    # The destination appears only when the entire document is ready. Never replace a file.
    with tempfile.NamedTemporaryFile(dir=path.parent) as tmp:
        tmp.write(data)
        tmp.flush()
        os.fsync(tmp.fileno())
        os.link(tmp.name, path)


def limit_output(size=MAX_REPORT):
    resource.setrlimit(resource.RLIMIT_FSIZE, (size, size))


def docker(args, env, data=b'', limit=MAX_REPORT):
    with tempfile.TemporaryFile() as out:
        try:
            child = subprocess.run([DOCKER, *args], input=data, stdout=out,
                                   stderr=subprocess.DEVNULL, env=env, cwd='/',
                                   preexec_fn=lambda: limit_output(limit), timeout=20)
        except subprocess.TimeoutExpired:
            raise Refused('Docker did not respond before the deadline.') from None
        if child.returncode == 65 and args[0] == 'run':
            raise InvalidInventory('Inventory rejected. Check the selected file and format.')
        require(child.returncode == 0 and out.tell() < limit,
                'Check unavailable. Verify the local Docker service and installed image.')
        out.seek(0)
        return out.read()


def local_engine():
    require(IMAGE and re.fullmatch('sha256:[0-9a-f]{64}', IMAGE) and DOCKER and
            os.path.isabs(DOCKER), 'Install the local checker first.')
    env = {k: os.environ[k] for k in ('HOME', 'DOCKER_CONFIG', 'DOCKER_CONTEXT') if k in os.environ}
    env.update(PATH='/usr/bin:/bin', LANG='C', DOCKER_CLI_HINTS='false')
    host = os.environ.get('DOCKER_HOST') or docker(
        ['context', 'inspect', '--format', '{{.Endpoints.docker.Host}}'], env).decode().strip()
    require(host.startswith('unix:///') and stat.S_ISSOCK(os.stat(host[7:]).st_mode),
            'A local Docker Unix socket is required.')
    env.pop('DOCKER_CONTEXT', None)
    env['DOCKER_HOST'] = host
    return env


PROFILE = ['run', '--pull=never', '--rm', '-i', '--network=none', '--read-only',
           '--cap-drop=ALL', '--security-opt=no-new-privileges', '--user=65534:65534',
           '--pids-limit=12', '--memory=160m', '--cpus=1', '--log-driver=none']


def worker_packages(env):
    fields = '--showformat=${binary:Package}\t${Version}\t${Architecture}\t${db:Status-Abbrev}\n'
    return docker([*PROFILE, '--entrypoint', '/usr/bin/timeout', IMAGE, '--kill-after=1s', '11s',
                   '/usr/bin/dpkg-query', '--show', fields], env)


# Reconnaissance keeps every hardening the inventory profile has but joins one
# authorized range network instead of none. The connect sweep is unprivileged:
# no raw-socket capability is granted, so only TCP connect scanning is possible.
RANGE_NAME = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}')
RECON_TARGET = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9.:-]{0,252}')
RECON_PORTS = re.compile(r'[0-9]{1,5}(-[0-9]{1,5})?(,[0-9]{1,5}(-[0-9]{1,5})?)*')


def recon_profile(network):
    return ['run', '--pull=never', '--rm', '-i', '--network=' + network, '--read-only',
            '--cap-drop=ALL', '--security-opt=no-new-privileges', '--user=65534:65534',
            '--pids-limit=16', '--memory=192m', '--cpus=1', '--log-driver=none']


def fetch(network, request, env):
    # One bounded HTTP request through a disposable worker joined only to the
    # authorized range. The request spec is validated by the worker; the host
    # bounds its size and the network name here.
    require(RANGE_NAME.fullmatch(network), 'Invalid range network.')
    payload = encoded(request).encode()
    require(0 < len(payload) <= MAX_INPUT, 'Invalid web request.')
    # The worker self-bounds the response (<=32 KiB body); allow headroom here.
    value = json.loads(docker([*recon_profile(network), IMAGE, 'web'], env, payload, limit=96 * 1024),
                       object_pairs_hook=unique)
    require(isinstance(value, dict) and value.get('schema') == 'scorchkit.web.v1' and
            type(value.get('status')) is int and isinstance(value.get('body'), str),
            'Invalid web response.')
    return value


def sweep(network, target, ports, fingerprint, env):
    # Host-side bounds as defense in depth; the engine has already authorized the
    # target and the worker validates target and ports again before any connect.
    require(RANGE_NAME.fullmatch(network) and RECON_TARGET.fullmatch(target) and
            RECON_PORTS.fullmatch(ports), 'Invalid reconnaissance request.')
    args = [*recon_profile(network), IMAGE, 'recon', target, ports]
    if fingerprint:
        args.append('--fingerprint')
    value = json.loads(docker(args, env), object_pairs_hook=unique)
    require(isinstance(value, dict) and value.get('schema') == 'scorchkit.recon.v1' and
            value.get('target') == target and isinstance(value.get('open'), list) and
            type(value.get('open_count')) is int and value['open_count'] == len(value['open']),
            'Invalid reconnaissance response.')
    return value


def observe(fmt, data, env):
    require(fmt in FORMATS, 'Invalid inventory format.')
    raw = docker([*PROFILE, IMAGE, fmt], env, data)
    value = json.loads(raw, object_pairs_hook=unique)
    keys = {'packages', 'declared_versions', 'declared_fingerprints'}
    require(isinstance(value, dict) and set(value) == keys | {'sha256', 'format', 'citation'}
            and all(type(value[k]) is int and 0 <= value[k] <= len(data) for k in keys)
            and max(value[k] for k in keys) == value['packages'], 'Invalid inventory response.')
    sha = hashlib.sha256(data).hexdigest()
    citation = hashlib.sha256(f"inventory/v1:{fmt}:{sha}:{value['packages']}".encode()).hexdigest()
    require((value['format'], value['sha256'], value['citation']) == (fmt, sha, citation),
            'Inventory response does not match the selected input.')
    return value


def report(observation):
    count = observation['packages']
    versions = count - observation['declared_versions']
    fingerprints = count - observation['declared_fingerprints']
    status = 'empty' if not count else ('incomplete' if versions or fingerprints else 'fields_present')
    summary = (f'{count} package entries. {versions} without a declared version. '
               f'{fingerprints} without fingerprint metadata.')
    return dict(schema='scorchkit.defense.v1', evidence=observation,
                review=dict(kind='metadata_presence', status=status, summary=summary,
                            limit='Field presence alone cannot verify package contents or a release.'))


def document(result):
    return (encoded(result) + '\n').encode()


def presentation(operation, evidence):
    if operation == 'report_verify':
        return dict(matches=True, citation=evidence['citation'])
    if operation == 'inventory_review':
        return report(evidence)
    return evidence


def measure(operation, fmt, data, saved, env):
    evidence = observe(fmt, data, env)
    if operation == 'report_verify' and saved != document(report(evidence)):
        raise Mismatch('Report differs from the recomputed document.')
    return evidence


def check(operation, fmt, data, saved, env):
    audit(operation, 'requested')
    try:
        result = presentation(operation, measure(operation, fmt, data, saved, env))
    except Exception:
        audit(operation, 'failed')
        raise
    audit(operation, 'completed')
    return result


def send(request_id, result=None, error=None):
    reply = dict(jsonrpc='2.0', id=request_id)
    if error is not None:
        reply['error'] = dict(code=error[0], message=error[1])
    else:
        reply['result'] = result
    print(encoded(reply), flush=True)


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError('Duplicate key')
    return obj


def tools_for(names, registry=TOOL_NAMES, *, read_only=True):
    return [dict(name=name, description=desc,
                  inputSchema=dict(type='object', properties={}, additionalProperties=False),
                  annotations=dict(readOnlyHint=read_only, openWorldHint=False))
            for name, desc in registry.items() if name in names]


def serve(fmt, data, saved, env, session=None):
    # A client cannot name a file, a Docker image, a target, a program or a provider.
    tools = [] if session else tools_for([name for name in TOOL_NAMES
                                          if saved is not None or name != 'report_verify'])
    phase = 'new'
    for _ in range(128):
        line = sys.stdin.buffer.readline(32769)
        if not line:
            return
        require(len(line) <= 32768 and line.endswith(b'\n'), 'Invalid message size.')
        try:
            req = json.loads(line.decode('utf-8'), object_pairs_hook=unique,
                             parse_constant=lambda _: None)
        except (ValueError, RecursionError):
            send(None, error=(-32700, 'Invalid JSON'))
            continue
        if not isinstance(req, dict) or req.get('jsonrpc') != '2.0' or not isinstance(req.get('method'), str):
            send(None, error=(-32600, 'Invalid request'))
            continue
        method = req['method']
        params = req.get('params', {})
        if 'id' not in req:
            if phase == 'starting' and method == 'notifications/initialized':
                phase = 'ready'
                if session:
                    session.observe_start()
            continue
        rid = req['id']
        if not (type(rid) is int and abs(rid) < 2**53 or
                isinstance(rid, str) and len(rid) <= 128) or not isinstance(params, dict):
            send(None, error=(-32600, 'Invalid request'))
        elif method == 'ping':
            send(rid, {})
        elif phase == 'new' and method == 'initialize':
            version = params.get('protocolVersion')
            supported = ('2024-11-05', '2025-03-26', '2025-06-18', '2025-11-25')
            if not isinstance(version, str):
                send(rid, error=(-32602, 'Missing protocol version'))
                continue
            send(rid, dict(protocolVersion=version if version in supported else supported[-1],
                           capabilities=dict(tools={}), serverInfo=dict(name='scorchkit-defense',
                                                                        version='0.1.0')))
            phase = 'starting'
        elif phase != 'ready':
            send(rid, error=(-32600, 'Initialize first'))
        elif method == 'tools/list':
            listing = session.discover() if session else dict(tools=tools)
            tools = listing['tools']
            send(rid, listing)
        elif method == 'tools/call':
            name = params.get('name')
            if (name not in [tool['name'] for tool in tools] or params.get('arguments', {}) != {}
                    or set(params) - {'name', 'arguments', '_meta'}):
                audit('tool', 'rejected')
                send(rid, error=(-32602, 'Unknown tool or unexpected argument'))
                continue
            try:
                if session:
                    answer, receipt = session.call(name, rid)
                else:
                    answer = check(name, fmt, data, saved, env)
                result = dict(content=[dict(type='text', text=encoded(answer))],
                              structuredContent=answer, isError=answer.get('decision') == 'denied'
                              or ('receipt' in answer and 'result' not in answer))
                if session:
                    result['_meta'] = {'scorchkit/receipt': receipt}
                send(rid, result)
            except (Refused, OSError, ValueError) as error:
                reason = {Mismatch: 'report_mismatch', InvalidInventory: 'invalid_inventory'}.get(
                    type(error), 'check_unavailable')
                send(rid, dict(content=[dict(type='text', text=reason)], isError=True))
        else:
            send(rid, error=(-32601, 'Unknown method'))
    raise Refused('Session message limit reached.')


class Arguments(argparse.ArgumentParser):
    def error(self, message):
        super().error('Invalid selection. See --help for usage.')


def main():
    parser = Arguments(description='Check one local inventory with the offline ScorchKit service.',
                       allow_abbrev=False, epilog='Scan returns JSON. Review prints a short summary. '
                       'Verify compares the exact saved report bytes to a fresh scan. '
                       'MCP offers aggregate tools bound to this file for the session.')
    parser.add_argument('mode', choices=['scan', 'review', 'verify', 'mcp'])
    parser.add_argument('file', type=Path, help='One operator-selected local inventory, up to 1 MiB')
    parser.add_argument('--format', choices=FORMATS, required=True)
    parser.add_argument('--save', type=Path, help='Save a new JSON report for scan or review')
    parser.add_argument('--report', type=Path, help='Existing defense report for verify or MCP')
    args = parser.parse_args()
    require((args.save is None or args.mode in ('scan', 'review')) and
            (args.report is None or args.mode in ('verify', 'mcp')) and
            (args.mode != 'verify' or args.report is not None), 'Invalid report selection.')
    audit(args.mode, 'requested')
    data = selected(args.file, MAX_INPUT)
    saved = selected(args.report, MAX_REPORT) if args.report is not None else None
    env = local_engine()
    if args.mode == 'mcp':
        signal.alarm(3600)
        serve(args.format, data, saved, env)
    else:
        op = 'report_verify' if args.mode == 'verify' else 'inventory_review'
        result = check(op, args.format, data, saved, env)
        if args.save is not None:
            save(args.save, document(result))
        if args.mode == 'review':
            print('Metadata status', result['review']['status'])
            print(result['review']['summary'], result['review']['limit'])
            print('Inventory citation', result['evidence']['citation'])
        else:
            print(encoded(result))
    audit(args.mode, 'completed')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, Refused, RecursionError) as exc:
        audit('request', 'failed')
        sys.exit(str(exc) if isinstance(exc, Refused) else 'Local operation failed. Check files and Docker.')
