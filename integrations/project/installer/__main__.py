"""Create a ScorchKit project or operate the current one."""
import argparse
import base64
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile

import capabilities
import attestation
import managed
from defense import Arguments
from containers import Docker
from files import (CLI, LOCAL, RELEASE, ROOT, TEMPLATE, child, digest, encode, new_project, project,
                   read, require, update, write)


def b64(data):
    return base64.b64encode(data).decode('ascii')


def module_name(value):
    if not re.fullmatch('[a-z][a-z0-9-]{0,39}', value):
        raise argparse.ArgumentTypeError('Expected a lowercase report name')
    return value


def report(engine, name, testing):
    # Transfer a fixed set of regular files. No build scripts, lock rewrites or dependency downloads.
    buffer = io.BytesIO()
    prefix = 'modules/custom/' + name + '/'
    exemplar = 'modules/custom/example-report/'
    for key in ('module.toml', 'Cargo.toml', 'Cargo.lock'):
        require(read(child(ROOT, prefix + key)) == TEMPLATE[exemplar + key],
                'Use the versioned SDK and the shipped report manifest')
    with tarfile.open(fileobj=buffer, mode='w') as tar:
        for key in ('Cargo.toml', 'Cargo.lock', 'src/lib.rs', '.scorchkit/sdk/Cargo.toml',
                    '.scorchkit/sdk/src/lib.rs'):
            sdk = key.startswith('.scorchkit/')
            data = read(child(ROOT, key if sdk else prefix + key), 65536)
            item = tarfile.TarInfo(key if sdk else 'modules/custom/report/' + key)
            item.size, item.mode = len(data), 0o600
            tar.addfile(item, io.BytesIO(data))
    wasm = engine.build(buffer.getvalue())
    fixture = b64(read(child(ROOT, prefix + 'fixtures/inventory.json'))) if testing else None
    result = engine.request('render', wasm=b64(wasm), digest=digest(wasm), fixture=fixture)
    text = result['report'].rstrip('\n') + '\n'
    if testing:
        require(text.encode() == read(child(ROOT, prefix + 'tests/expected.txt'), 4097),
                'Unexpected output for report fixture')
    else:
        dest = child(ROOT, 'reports/exports/' + name + '-' + result['citation'][:12] + '-' +
                     digest(wasm)[:12] + '.txt', True)
        document = (text + '\nInventory citation ' + result['citation'] + '\n').encode()
        if dest.exists():
            require(read(dest) == document, 'Preserving modified export')
        else:
            write(dest, document, True)
        result['export'] = str(dest.relative_to(ROOT))
    write(child(LOCAL, 'build/' + name + '.wasm', True), wasm)
    return result


def footprint(engine, args):
    operation = dict(kind=args.kind)
    if args.kind == 'show':
        operation.update(at=args.at, since=args.since)
    else:
        raw = read(args.input.absolute(), 16384)
        operation.update(parent=None if args.parent == 'initial' else args.parent, input=b64(raw))
        if args.kind == 'apply':
            operation['approval'] = args.approval
    result = engine.request('footprint', operation=operation)
    if args.kind != 'show':
        require(result['snapshot']['input_sha256'] == digest(raw) and
                result['snapshot']['parent'] == operation['parent'], 'Release input mismatch')
    if not args.text:
        return result
    lines = ['Project ' + result['project'], 'Footprint ' + result['state']]
    if result['snapshot']:
        snapshot = result['snapshot']
        lines.append('Revision ' + result['identity'])
        lines.append('Parent ' + (snapshot['parent'] or 'initial'))
        if result.get('since'):
            lines.append('Compared with ' + result['since'])
        for key, value in snapshot['declaration'].items():
            if key not in ('schema', 'project'):
                lines.append(key + ' ' + (json.dumps(value, sort_keys=True) if value is not None else 'unknown'))
        for key, value in snapshot['links'].items():
            lines.append('Link ' + key + ' ' + json.dumps(value, sort_keys=True))
        if 'changes' in result:
            lines.append('Changes ' + json.dumps(result['changes'], sort_keys=True))
        if 'approval' in result:
            lines.append('Approval ' + result['approval'] + ' (valid for 5 minutes)')
    return chr(10).join(lines)


HOSTS = ('cli', 'codex', 'claude', 'omp')


def enforcement():
    # Prior local qualification is separate from detection on this host.
    checked = {'cli': 'public_commands_and_no_hook_stdio', 'codex': 'app_server_status_check_submit',
               'claude': 'initialized_connection', 'omp': 'tool_discovery'}
    return {name: dict(installed=name == 'cli' or bool(shutil.which(name)), prior_local_test=checked[name],
                       authority='rust_service', trusted_hook=False, live_review='unverified',
                       current_session='unverified') for name in HOSTS}


def components(kit, status):
    """Describe only observations available after preflight, health checks and a live reply."""
    host = os.uname()

    def image(name, executable, role, state, basis, **facts):
        return dict(executable=executable, role=role, platform=kit['platform'], image=kit['images'][name],
                    state=state, basis=basis, **facts)

    return dict(
        launcher=dict(executable='scorchkit-project', role='host_launcher', version=RELEASE['version'],
                      platform=host.sysname.lower() + '/' + host.machine, state='running',
                      basis=['local_build_seal', 'matching_project_lock']),
        runtime=image('runtime', 'scorchkit-runtime', 'project_authority', 'healthy',
                      ['pinned_service', 'docker_health', 'database_socket_mount', 'project_socket_reply'], version=status['version']),
        database=image('database', 'postgres', 'persistent_records', 'healthy',
                       ['pinned_service', 'docker_health', 'database_socket_mount', 'original_volume', 'writable_records_mount'],
                       storage='original'),
        worker=image('worker', 'scorchkit-worker', 'inventory_measurement', 'image_verified',
                     ['image_id', 'native_platform']),
        builder=image('builder', 'sh', 'custom_report_compiler', 'image_verified',
                      ['image_id', 'native_platform'], script='/usr/local/bin/build-module'),
    )


def create(destination, host):
    # Use the same public startup path. Only the selected local Docker context crosses the boundary.
    require(not os.path.lexists(destination), 'Destination already exists. No files changed.')
    engine = Docker('0' * 32)
    ready = engine.preflight()
    new_project(destination)
    out = subprocess.run([sys.executable, '-I', CLI, 'up'], cwd=destination, env=engine.env,
                         capture_output=True, timeout=360)
    require(out.returncode == 0, 'Project created. Check Docker and retry up in the new directory.')
    status = json.loads(out.stdout)
    return dict(project=status['project'], version=RELEASE['version'], status=status, host=host,
                enforcement=enforcement(), kit=ready, next='Open the project and run scorchkit-project managed example')


def action(args, old, uid):
    op = args.action
    engine = Docker(uid)
    if op in ('upgrade', 'rollback', 'preflight'):
        require(old.get('platform', 'linux/arm64') == RELEASE['platform'], 'Keep the original platform')
        if old != RELEASE:
            engine.stopped()
        else:
            require(read(child(ROOT, '.scorchkit/storage.json')) == engine.storage(), 'Wrong project storage')
        ready = engine.preflight()
        if op == 'preflight':
            return dict(version=old['version'], target=RELEASE['version'], project=uid,
                        storage='original', kit=ready, enforcement=enforcement())
        if old != RELEASE:
            engine.stopped()
        return dict(update(old, rollback=op == 'rollback'), enforcement=enforcement(), kit=ready)
    if op == 'footprint':
        return footprint(engine, args)
    if op == 'up':
        return engine.up()
    if op == 'down':
        return engine.down()
    if op == 'doctor':
        omp = shutil.which('omp')
        require(not omp or not {'scorchkit-inventory', 'scorchkit-reader'}.intersection(Path(omp).resolve().parts),
                'Install native OMP on PATH and keep legacy launchers under separate names')
        ready = engine.preflight()
        status = engine.request('status', verify_services=True)
        return dict(status=status, omp=omp, tmux=bool(shutil.which('tmux')), kit=ready,
                    enforcement=enforcement(), components=components(ready, status))
    if op == 'observe':
        raw = read(args.input.absolute())
        result = engine.request('observe', module=args.format, input=b64(raw),
                                source=args.source, build=args.build)
        row = result['latest']
        expected = f"inventory/v1:{args.format}:{digest(raw)}:{row['packages']}"
        require(row['sha256'] == digest(raw) and row['citation'] == digest(expected.encode()),
                'Inventory identity mismatch')
        return result
    if op in ('test-report', 'report'):
        return report(engine, args.name, op == 'test-report')
    if op == 'backup':
        snapshot = engine.request('history')
        require(snapshot['records'], 'No records to save')
        raw = encode(dict(snapshot, schema='scorchkit.project-snapshot/v1'))
        write(args.output.absolute(), raw, True)
        return {'sha256': digest(raw), 'records': len(snapshot['records'])}
    if op == 'restore':
        raw = read(args.input.absolute())
        require(args.sha256 == digest(raw), 'Snapshot checksum mismatch')
        data = json.loads(raw)
        require(isinstance(data, dict) and set(data) == {'schema', 'project', 'records'} and
                data['schema'] == 'scorchkit.project-snapshot/v1' and
                isinstance(data['project'], str) and re.fullmatch('[0-9a-f]{32}', data['project']) and
                isinstance(data['records'], list), 'Invalid snapshot envelope')
        require(data['project'] != uid, 'Use another project as the restore destination')
        return engine.request('restore', records=data['records'])
    return engine.request(op)


def main():
    os.umask(0o077)
    parser = Arguments(prog='scorchkit-project', allow_abbrev=False, description=__doc__)
    parser.add_argument('--version', action='version', version='%(prog)s ' + RELEASE['version'])
    commands = parser.add_subparsers(required=True, dest='action')
    create_project = commands.add_parser('create', help='verify the kit, create and start one private project')
    create_project.add_argument('destination', type=Path)
    create_project.add_argument('--host', choices=HOSTS, default='cli', help='select a handoff without launching a host')
    commands.add_parser('preflight', help='verify a project before changing versions')
    commands.add_parser('init', help='create a new project').add_argument('destination', type=Path)
    for op, description in [('up', 'start or resume project services'), ('down', 'stop and retain storage'),
                            ('status', 'refresh the project context'), ('history', 'show retained facts'),
                            ('doctor', 'verify project, engine and host selection'),
                            ('upgrade', 'apply a newer kit'), ('rollback', 'apply an older kit')]:
        commands.add_parser(op, help=description)
    count = commands.add_parser('observe', help='count a supplied local inventory')
    count.add_argument('input', type=Path)
    count.add_argument('--format', choices=('cargo_lock', 'npm_lock', 'cyclone_dx', 'spdx'), required=True)
    count.add_argument('--source', metavar='COMMIT')
    count.add_argument('--build', metavar='COMMIT')
    for key in ('test-report', 'report'):
        commands.add_parser(key, help='compile and render a local report').add_argument('name', type=module_name)
    commands.add_parser('backup', help='export inventory observations only').add_argument('output', type=Path)
    restore = commands.add_parser('restore', help='import verified facts into a fresh project')
    restore.add_argument('input', type=Path)
    restore.add_argument('--sha256', required=True)
    releases = commands.add_parser('footprint', help='inspect or declare a private release snapshot')
    operations = releases.add_subparsers(required=True, dest='kind')
    for kind in ('show', 'preview', 'apply'):
        operation = operations.add_parser(kind)
        operation.add_argument('--text', action='store_true', help='display a private terminal summary')
        if kind == 'show':
            operation.add_argument('--at', metavar='REVISION')
            operation.add_argument('--since', metavar='EARLIER_REVISION')
        else:
            operation.add_argument('input', type=Path)
            operation.add_argument('--parent', required=True, help='accepted revision or initial')
            if kind == 'apply':
                operation.add_argument('--approval', required=True, help='matching preview receipt')
    managed.commands(commands)
    capabilities.review_commands(commands)
    capabilities.commands(commands)
    args = parser.parse_args()
    require(attestation.verify_candidate(CLI) == RELEASE, 'Candidate changed during startup')
    if args.action == 'create':
        return create(args.destination, args.host)
    if args.action == 'managed':
        return managed.run(args)
    if args.action == 'review':
        return capabilities.review(args)
    if args.action in capabilities.COMMANDS:
        return capabilities.run(args)
    if args.action == 'init':
        return new_project(args.destination)
    event = 'footprint-' + args.kind if args.action == 'footprint' else args.action
    with project(event) as (manifest, uid):
        return action(args, manifest, uid)


try:
    output = main()
    if output is not None:
        print(output if isinstance(output, str) else json.dumps(output, sort_keys=True, indent=2))
        if isinstance(output, dict) and (output.get('decision') == 'denied' or
                                         'receipt' in output and not output.get('result')):
            sys.exit(1)
except KeyboardInterrupt:
    print('scorchkit-project: interrupted', file=sys.stderr)
    sys.exit(130)
except (ValueError, KeyError, TypeError, AttributeError, OSError, subprocess.SubprocessError) as exc:
    message = str(exc) if type(exc) is ValueError else 'Check files, local services and permissions'
    print('scorchkit-project: ' + message, file=sys.stderr)
    sys.exit(1)
