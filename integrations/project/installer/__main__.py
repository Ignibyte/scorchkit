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

from containers import Docker
from files import (LOCAL, RELEASE, ROOT, TEMPLATE, child, digest, encode, new_project, project,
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


def action(args, old, uid):
    op = args.action
    if op in ('upgrade', 'rollback'):
        return update(old, rollback=op == 'rollback')
    engine = Docker(uid)
    if op == 'up':
        return engine.up()
    if op == 'down':
        return engine.down()
    if op == 'doctor':
        omp = shutil.which('omp')
        require(omp and not {'scorchkit-inventory', 'scorchkit-reader'}.intersection(Path(omp).resolve().parts),
                'Install native OMP on PATH and keep legacy launchers under separate names')
        return dict(status=engine.request('status'), omp=omp, tmux=bool(shutil.which('tmux')))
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
    parser = argparse.ArgumentParser(prog='scorchkit-project', description=__doc__)
    parser.add_argument('--version', action='version', version='%(prog)s ' + RELEASE['version'])
    commands = parser.add_subparsers(required=True, dest='action')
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
    commands.add_parser('backup', help='export stored review facts').add_argument('output', type=Path)
    restore = commands.add_parser('restore', help='import verified facts into a fresh project')
    restore.add_argument('input', type=Path)
    restore.add_argument('--sha256', required=True)
    args = parser.parse_args()
    if args.action == 'init':
        return new_project(args.destination)
    with project(args.action) as (manifest, uid):
        return action(args, manifest, uid)


try:
    print(json.dumps(main(), sort_keys=True, indent=2))
except (ValueError, KeyError, TypeError, AttributeError, OSError, subprocess.SubprocessError) as exc:
    message = str(exc) if type(exc) is ValueError else 'Check files, local services and permissions'
    print('scorchkit-project: ' + message, file=sys.stderr)
    sys.exit(1)
