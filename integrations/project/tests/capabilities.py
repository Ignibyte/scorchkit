"""Exercise the shipped capability report and MCP service with a disposable project."""
from contextlib import contextmanager
import json
from pathlib import Path
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import zipfile

from acceptance import CLI, EXAMPLE, Installation, check

DEFENSE = Path(__file__).resolve().parents[2] / 'defense'
sys.path.insert(0, str(DEFENSE))
import test_codex

NAMES = ['inventory_scan', 'inventory_review', 'report_verify']
GRANTS = [arg for name in NAMES for arg in ('--allow', name)]
INPUT = ['--input', str(EXAMPLE / 'fixtures/inventory.json'), '--format', 'cyclone_dx']
REPORT = ['--report', '.local/private-canary.json']


def send(client, method, **params):
    message = dict(jsonrpc='2.0', method=method, params=params)
    if not method.startswith('notifications/'):
        message['id'] = 1
    client.stdin.write(json.dumps(message) + '\n')
    client.stdin.flush()
    if 'id' in message:
        line = client.stdout.readline(32768)
        check(line and 'private-canary' not in line, 'Missing or unredacted MCP response')
        return json.loads(line)


@contextmanager
def server(instance, folder, args):
    client = subprocess.Popen([CLI, 'defense-mcp', *args], cwd=folder, env=instance.env,
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        signal.alarm(100)
        check('result' in send(client, 'initialize', protocolVersion='2025-06-18'), 'Initialize')
        send(client, 'notifications/initialized')
        yield client
    finally:
        signal.alarm(0)
        client.stdin.close()
        client.wait(timeout=20)
        errors = client.stderr.read()
        check(client.returncode == 0 and 'private-canary' not in errors, 'Server error or unsafe diagnostic')


def catalog(client, names):
    reply = send(client, 'tools/list')['result']
    data = reply['_meta']['scorchkit/capabilities']
    check([tool['name'] for tool in reply['tools']] == data['advertised'] == data['callable'] == names,
          'Advertised operations diverged')
    check([o['name'] for o in data['operations'] if o['advertised']] == names, 'Inaccurate catalog')
    return data


def invoke(client, name, **args):
    return send(client, 'tools/call', name=name, arguments=args)


def release(instance, folder, uid, version, parent='initial'):
    doc = dict(schema='scorchkit.footprint/v1', project=uid, release=version,
               policy='rules-1', components=[dict(id='web')])
    path = folder / '.local/release.json'
    path.write_text(json.dumps(doc))
    args = [path, '--parent', parent]
    preview = instance.run(folder, 'footprint', 'preview', *args)
    return instance.run(folder, 'footprint', 'apply', *args, '--approval', preview['approval'])['identity']


def codex(instance, folder, args):
    config = instance.root / 'codex'
    config.mkdir()
    (config / 'config.toml').write_text('[projects.' + json.dumps(str(folder)) +
        ']\ntrust_level = "trusted"\n[analytics]\nenabled = false\n')
    (folder / '.codex').mkdir(exist_ok=True)
    (folder / '.codex/config.toml').write_text('[mcp_servers.scorchkit_defense]\ncommand = ' +
        json.dumps(str(instance.kit / CLI)) + '\nargs = ' + json.dumps(['defense-mcp', *args]) +
        '\ncwd = ' + json.dumps(str(folder)) + '\nenv_vars = ["DOCKER_HOST", "TMPDIR"]\n')
    env = dict(instance.env, CODEX_HOME=str(config))
    client = subprocess.Popen([shutil.which('codex'), 'app-server'], env=env, cwd=folder,
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    try:
        signal.alarm(100)
        test_codex.verify(client, folder)
    finally:
        signal.alarm(0)
        client.stdin.close()
        try:
            client.wait(timeout=5)
        except subprocess.TimeoutExpired:
            client.terminate()
            client.wait(timeout=5)


def exercise(instance):
    folder = instance.root / 'Project'
    uid = instance.start(folder)['project']
    def query(*args):
        return instance.run(folder, 'capabilities', *args)
    check('missing_footprint' in query(*INPUT, *GRANTS)['operations'][0]['gaps'], 'Missing scope')
    revision = release(instance, folder, uid, 'r1')
    result = query(*INPUT, *GRANTS)
    check(result['callable'] == NAMES[:2] and result['advertised'] == [] and
          result['revision'] == revision and result['policy'] == 'rules-1' and
          result['operations'][2]['gaps'] == ['missing_report'], 'Eligibility mismatch')
    check({u['name']: u['packaged'] for u in result['utilities'] if not u['registered']} ==
          {'sqv': True, 'jq': False} and any(u['name'] == 'dpkg-query' and u['registered']
          and u['packaged'] and u['operation'] == 'worker_inventory' for u in result['utilities']),
          'Incorrect utility scope')
    check(query(*INPUT)['operations'][0]['gaps'] == ['missing_grant'], 'Granted by default')
    check(query(*GRANTS, *INPUT[2:])['operations'][0]['gaps'] == ['missing_inventory'], 'Missing input')
    check(query(*GRANTS, *INPUT[:2])['operations'][0]['gaps'] == ['missing_format'], 'Missing format')
    missing = '.local/private-canary.json'
    check(query('--input', missing, *GRANTS, *INPUT[2:])['operations'][0]['gaps'] ==
          ['missing_inventory'], 'Missing selected file')
    for args in (['--allow', missing], ['--format', missing], [missing]):
        denied = subprocess.run([CLI, 'defense-mcp', *args], env=instance.env, cwd=folder,
                                text=True, capture_output=True, timeout=10)
        check(denied.returncode == 2 and not denied.stdout and 'private-canary' not in denied.stderr,
              'Refused argument leaked')
    with server(instance, folder, INPUT + GRANTS + REPORT) as client:
        check(catalog(client, NAMES[:2])['operations'][2]['gaps'] == ['missing_report'], 'Missing file')
    with server(instance, folder, INPUT + GRANTS) as client:
        check('error' in invoke(client, NAMES[0]), 'No discovery')
        first = catalog(client, NAMES[:2])
        for name in [*NAMES[2:], 'sqv', 'dpkg-query', 'jq', 'private-canary']:
            check('error' in invoke(client, name), 'Unexpected operation')
        check('error' in invoke(client, NAMES[0], path='private-canary'), 'Accepted tool input')
        check(all(row['last_verified_run'] is None for row in catalog(client, NAMES[:2])['operations']),
              'Invalid run counted')
        observed = invoke(client, NAMES[0])['result']['structuredContent']
        check(observed['packages'] == 2, 'Measurement failed')
        proof = catalog(client, NAMES[:2])['operations'][0]['last_verified_run']
        check(proof['binding'] == first['binding'] and proof['citation'] == observed['citation'], 'Stale proof')
        with server(instance, folder, INPUT + GRANTS[2:4]) as other:
            restricted = catalog(other, [NAMES[1]])
            check(restricted['session'] != first['session'] and restricted['revision'] == revision and
                  all(o['last_verified_run'] is None for o in restricted['operations']), 'Old receipt')
            before = (folder / '.local/activity.ndjson').stat().st_size
            check('error' in invoke(other, NAMES[0]) and
                  (folder / '.local/activity.ndjson').stat().st_size == before, 'Unlisted dispatch')
            check(invoke(other, NAMES[1])['result']['structuredContent']['evidence'] == observed,
                  'Authorized subset')
        release(instance, folder, uid, 'r2', revision)
        check(invoke(client, NAMES[0])['result']['isError'], 'Used a previous revision')
        check(catalog(client, [])['restart_required'], 'Reopened stale session')
    reference = folder / REPORT[1]
    reference.write_bytes(b'wrong')
    bound = INPUT + GRANTS + REPORT
    with server(instance, folder, bound) as client:
        second = catalog(client, NAMES)
        check(second['session'] != first['session'] and second['binding'] != first['binding'] and
              all(row['last_verified_run'] is None for row in second['operations']), 'Reused old run')
        check(invoke(client, NAMES[2])['result']['isError'] and
              catalog(client, NAMES)['operations'][2]['last_verified_run'] is None, 'Mismatch counted')
    image_loss(instance, folder, bound)
    reference.unlink()
    subprocess.run([shutil.which('scorchkit-defense'), 'scan', *INPUT[1:], '--save', reference], check=True,
                   env=instance.env, cwd=folder, capture_output=True, timeout=45)
    codex(instance, folder, bound)
    with server(instance, folder, bound) as client:
        catalog(client, NAMES)
        instance.run(folder, 'down')
        check(catalog(client, [])['gaps'] == ['service_unavailable'], 'Stale service')
        instance.run(folder, 'up')
        check(catalog(client, [])['restart_required'], 'Stale binding')
    audit = (folder / '.local/activity.ndjson').read_text()
    check('private-canary' not in audit and 'defense-inventory_scan' in audit and
          'failed' in audit and 'complete' in audit, 'Missing or unsafe audit')
    print('PASS scope, grants, prerequisites, discovery, verified run, invalidation and redacted events')


def image_loss(instance, folder, bound):
    # Simulate loss of the worker between an actual measurement and its final image check.
    # Only the test home's Docker executable is selected. Never touch the daemon's images.
    tools = instance.root / 'test-tools'
    tools.mkdir()
    binary = tools / 'docker'
    binary.write_text("""#!/usr/bin/python3 -I
import os, sys, subprocess
from pathlib import Path
real = Path.home() / 'bin/docker'
mark = Path.home() / 'no-image'
if sys.argv[1:3] == ['image', 'inspect'] and mark.exists():
    sys.exit(1)
if sys.argv[1] == 'run':
    status = subprocess.call([real, *sys.argv[1:]])
    mark.touch()
    sys.exit(status)
os.execv(real, [str(real), *sys.argv[1:]])
""")
    binary.chmod(0o700)
    original = instance.env
    instance.env = dict(original, PATH=str(tools) + ':' + original['PATH'])
    try:
        with server(instance, folder, bound) as client:
            catalog(client, NAMES)
            result = invoke(client, NAMES[2])['result']
            check(result['isError'] and result['content'][0]['text'] == 'check_unavailable',
                  'Stale mismatch surfaced')
            check(catalog(client, [])['gaps'] == ['context_changed', 'worker_unavailable'],
                  'Lost worker reason')
    finally:
        instance.env = original


def absent(root, kit):
    # A fixture release with an unavailable image. Never remove or retag installed images.
    test = root / 'offline'
    test.mkdir()
    with zipfile.ZipFile(kit / CLI) as src, (test / CLI).open('xb') as output:
        output.write(b'#!/usr/bin/python3 -I\n')
        with zipfile.ZipFile(output, 'w') as archive:
            for name in src.namelist():
                data = src.read(name)
                if name == 'release.json':
                    data = json.dumps(dict(json.loads(data), worker='sha256:' + '1' * 64)).encode()
                archive.writestr(name, data)
    (test / CLI).chmod(0o700)
    # A modified launcher must now be refused even before it can create a project.
    instance = Installation(test, kit)
    instance.run(test, 'init', 'Rejected', executable=test / CLI, fail=True)
    check(not (test / 'Rejected').exists(), 'Changed worker pin admitted')
    # Exercise the independent service contract with an absent, unqualified context.
    tools = test / 'tools'
    tools.mkdir()
    binary = tools / 'docker'
    binary.write_text("""#!/usr/bin/python3 -I
import json, os, subprocess, sys
from pathlib import Path
real = Path.home() / 'bin/docker'
args = sys.argv[1:]
if args[0] == 'exec' and args[-1] == 'request':
    data = json.loads(sys.stdin.buffer.read())
    if data['action'] == 'capabilities':
        data['context'].update(image='sha256:' + '1' * 64, present=False)
    sys.exit(subprocess.run([real, *args], input=json.dumps(data).encode()).returncode)
os.execv(real, [str(real), *args])
""")
    binary.chmod(0o700)
    try:
        folder = test / 'Offline'
        release(instance, folder, instance.start(folder)['project'], 'r1')
        instance.env['PATH'] = str(tools) + ':' + instance.env['PATH']
        with server(instance, folder, INPUT + GRANTS) as client:
            data = catalog(client, [])
            check(not data['worker_available'] and 'worker_unavailable' in data['operations'][0]['gaps']
                  and 'unqualified_worker' in data['operations'][0]['gaps']
                  and 'error' in invoke(client, NAMES[0]), 'Worker missing')
        print('PASS missing worker and unqualified image')
    finally:
        instance.cleanup()


if __name__ == '__main__':
    if not __debug__:
        sys.exit('Run with assertions enabled')
    signal.signal(signal.SIGALRM, test_codex.expired)
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as directory:
        installation = Installation(Path(directory).resolve(), Path(sys.argv[1]).resolve(strict=True))
        try:
            exercise(installation)
            absent(installation.root, installation.kit)
        finally:
            installation.cleanup()
