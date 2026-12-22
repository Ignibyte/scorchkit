"""Exercise receipt persistence, input binding and live isolation using disposable project storage."""
import base64
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time

from capabilities import (CLI, INPUT, Installation, catalog, check, invoke, release, server,
                          test_codex)

SCAN = 'inventory_scan'
WORKER = 'worker_inventory'
GRANT = ['--allow', SCAN]
FIXTURES = [
    ('cargo_lock', b'version = 4\n[[package]]\nname = "worker-canary"\nversion = "1"\n', 1),
    ('npm_lock', b'{"lockfileVersion":3,"packages":{"":{},"node_modules/a":{"version":"1"}}}', 1),
    ('spdx', b'{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT",'
             b'"packages":[{"name":"worker-canary","SPDXID":"SPDXRef-a"}]}', 1),
    ('cyclone_dx', None, 2),
]


# The wrapper only runs inside this fixture's disposable home. Delegate to the selected Docker
# executable except for controlled worker failures. Record the ID to inspect a running container.
WRAPPER = r'''#!/usr/bin/python3 -I
from pathlib import Path
import json, subprocess, os, sys, time
home = Path.home()
real = str(home / 'bin/docker')
args = sys.argv[1:]
mode = (home / 'mode').read_text()
if mode == 'missing' and args[:2] == ['image', 'inspect']:
    sys.exit(1)
if args[0] != 'run':
    os.execv(real, [real, *args])
(home / 'started').touch()
if mode == 'interrupt':
    time.sleep(2)
    sys.exit(1)
if mode == 'too-big':
    os.write(1, b'x' * 20000)
    sys.exit(0)
if mode == 'broken':
    print('worker-canary')
    sys.exit(0)
if mode == 'exhausted':
    sys.exit(137)
if mode == 'edited':
    raw = subprocess.check_output([real, *args])
    result = json.loads(raw)
    result['declared_versions'] = 1
    print(json.dumps(result))
    sys.exit(0)
if mode == 'packages':
    (home / 'profile').write_text(json.dumps(args))
    os.execv(real, [real, 'run', '--cidfile', str(home / 'package-cid'), *args[1:]])
if mode == 'delay':
    child = subprocess.Popen([real, 'run', '--cidfile', str(home / 'cid'), *args[1:]], stdin=subprocess.PIPE)
    sys.exit(child.wait(timeout=18))
os.execv(real, [real, *args])
'''


class Project(Installation):
    def cli(self, *args, **kwargs):
        return self.run(self.folder, *args, **kwargs)

    def history(self):
        return self.cli('defense-history')['attempts']

    def count(self):
        return len(self.cli('history')['records'])

    def refusal(self, *args):
        process = subprocess.run([CLI, 'defense-run', *args], cwd=self.folder, env=self.env,
                                 capture_output=True, timeout=55)
        check(process.returncode == 1 and b'worker-canary' not in process.stdout + process.stderr,
              'Expected redacted refusal')
        event = json.loads((self.folder / '.local/activity.ndjson').read_text().splitlines()[-1])
        check(event['action'] == 'defense-run' and event['state'] == 'failed', 'Inaccurate host audit')
        return json.loads(process.stdout)['receipt']['outcome']

    def formats(self):
        sequence = 0
        for fmt, data, count in FIXTURES:
            path = self.folder / INPUT[1]
            if data:
                path = self.folder / '.local/worker-canary'
                path.write_bytes(data)
            args = ['--input', str(path), '--format', fmt, *GRANT]
            expected = hashlib.sha256(path.read_bytes()).hexdigest()
            citation = hashlib.sha256(f'inventory/v1:{fmt}:{expected}:{count}'.encode()).hexdigest()
            key = hashlib.sha256(fmt.encode()).hexdigest()[:32]
            run = ['defense-run', SCAN, *args, '--request-id', key]
            result = self.cli(*run)
            sequence += 1
            check(result['result']['citation'] == citation and not result['replay']
                  and result['receipt']['outcome']['position'] == sequence, 'Wrong application occurrence')
            retry = self.cli(*run)
            check(retry == dict(result, replay=True), 'Retry ran twice')
            with server(self, self.folder, args) as client:
                catalog(client, [SCAN])
                answer = invoke(client, SCAN)['result']
                proof = answer['_meta']['scorchkit/receipt']
                check(answer['structuredContent'] == result['result'] and not proof['replay']
                      and proof['attempt']['request'] != key, 'Different measurement')
                repeated = invoke(client, SCAN)['result']['_meta']['scorchkit/receipt']
                check(repeated == dict(proof, replay=True), 'Duplicate MCP dispatch')
            sequence += 1
            records = self.cli('history')['records']
            check(len(records) == sequence and records[-1] == records[-2]
                  and records[-1]['citation'] == citation, 'Retry or independent occurrence lost')
            print('PASS', fmt, 'CLI, MCP, retry, occurrence and original citation', citation[:12])
        self.cli('defense-run', SCAN, *INPUT, *GRANT, '--request-id', 'e' * 32)
        self.cli('defense-run', 'inventory_review', *INPUT, '--allow', 'inventory_review',
                 '--request-id', 'e' * 32, fail=True)
        self.cli('down')
        self.cli('up')
        check(self.cli(*run) == dict(result, replay=True), 'Restart lost replay')
        check(self.count() == sequence + 1, 'Mismatch after restart')
        page = self.history()
        check(len(page) == sequence + 1 and all(row['attempt']['scope']['project'] == self.uid and
              row['attempt']['scope']['revision'] == self.revision for row in page), 'Scope failure')
        earlier = self.cli('defense-history', '--before', str(page[0]['ordinal']))
        check(earlier['attempts'] == page[1:] and earlier['before'] is None, 'Incorrect cursor')
        print('PASS request conflict, restart, pagination and project scope')

    def service(self, **request):
        data = subprocess.check_output(['docker', 'compose', '--env-file', '/dev/null', '-p',
               'sk' + self.uid, 'exec', '-T', 'engine', 'scorchkit-runtime', 'request'], cwd=self.folder,
               input=json.dumps(request).encode(), env=dict(self.env, PROJECT_ID=self.uid), timeout=20)
        return json.loads(data)

    def report_contract(self):
        data = (self.folder / INPUT[1]).read_bytes()
        observed = self.history()[0]['outcome']['evidence']
        changed = json.dumps(dict(schema='scorchkit.defense.v1', evidence=observed,
                                  review={'status': 'worker-canary'})).encode()
        before = self.count()
        context = dict(session='7' * 32, image=self.image, present=True, grants=['report_verify'],
                       format='cyclone_dx', inventory=hashlib.sha256(data).hexdigest(),
                       report=hashlib.sha256(changed).hexdigest())
        binding = self.service(action='capabilities', context=context)['binding']
        key = dict(request='4' * 32, binding=binding)
        start = self.service(action='worker', operation=dict(
            kind='begin', name='report_verify', context=context, **key))
        check(start['receipt']['outcome'] is None, 'New attempt already terminal')
        done = dict(kind='finish', **key, result=dict(kind='application', evidence=observed,
            input=base64.b64encode(data).decode(), document=base64.b64encode(changed).decode()))
        end = self.service(action='worker', operation=done)
        replay = self.service(action='worker', operation=done)
        check(end['receipt']['outcome']['reason'] == 'invalid_result' and not end['replay']
              and replay == dict(end, replay=True) and self.count() == before, 'Report contract')
        path = self.folder / '.local/selected.json'
        path.write_bytes(data)
        with server(self, self.folder, ['--input', str(path), *INPUT[2:], *GRANT]) as client:
            catalog(client, [SCAN])
            check(invoke(client, SCAN)['result']['structuredContent'] == observed, 'Replay precondition')
            path.write_bytes(data + b' ')
            check(invoke(client, SCAN)['result']['isError'] and
                  catalog(client, [])['gaps'] == ['input_changed'], 'Stale replay')
        check(self.count() == before + 1, 'Replayed selection produced a new event')
        print('PASS canonical report rejection at service, finish replay and changed selection')

    def packages(self):
        prefix = ['--allow', WORKER]
        baseline = self.count()
        result = self.cli('defense-run', WORKER, *prefix)
        proof = result['result']
        check(proof['kind'] == WORKER and proof['packages'] == 80 and proof['image'] == self.image,
              'Worker identity')
        with server(self, self.folder, prefix + INPUT + ['--report', INPUT[1]]) as client:
            catalog(client, [WORKER])
            result = invoke(client, WORKER)['result']
            scope = result['_meta']['scorchkit/receipt']['attempt']['scope']
            check(result['structuredContent'] == proof and all(scope[key] is None for key in
                  ['inventory', 'format', 'report']), 'Package mismatch or unrelated input')
            check('error' in invoke(client, WORKER, command='worker-canary'), 'Extra parameters')
        raw = subprocess.check_output(['docker', 'run', '--pull=never', '--rm', '--network=none',
            '--read-only', '--cap-drop=ALL', '--security-opt=no-new-privileges', '--user=65534:65534',
            '--pids-limit=12', '--memory=160m', '--cpus=1', '--log-driver=none',
            '--entrypoint', '/usr/bin/grep', self.image, '-c', '^Status: install ok installed$',
            '/var/lib/dpkg/status'], env=self.env, timeout=20)
        check(int(raw) == proof['packages'] and baseline == self.count(), 'Mixed package domains')
        print('PASS CLI and MCP worker inventory against installed package records')

    def failures(self):
        baseline = self.count()
        attempt = [SCAN, *INPUT, '--request-id', '5' * 32]
        denied = self.refusal(*attempt)
        check(denied['gaps'] == ['missing_grant'] and self.refusal(*attempt) == denied,
              'Unapproved check or duplicated denial')
        path = self.folder / '.local/bad.json'
        path.write_bytes(b'worker-canary')
        check(self.refusal(SCAN, '--input', path, *INPUT[2:], *GRANT)['reason'] == 'invalid_inventory',
              'Malformed input')
        path.write_bytes(b' ' * ((1 << 20) + 1))
        self.cli('defense-run', SCAN, '--input', path, *INPUT[2:], *GRANT, fail=True)
        path.write_bytes((self.folder / INPUT[1]).read_bytes())
        with server(self, self.folder, ['--input', str(path), *INPUT[2:], *GRANT]) as client:
            catalog(client, [SCAN])
            path.write_bytes(b'worker-canary')
            check(invoke(client, SCAN)['result']['isError'], 'Replaced selection')
        check(self.history()[0]['outcome']['reason'] == 'input_changed', 'Missing replacement event')
        home = Path(self.env['HOME'])
        tools = self.root / 'fixture-tools'
        tools.mkdir()
        binary = tools / 'docker'
        binary.write_text(WRAPPER)
        binary.chmod(0o700)
        self.env['PATH'] = str(tools) + ':' + self.env['PATH']
        mode = home / 'mode'
        for scenario, expected in [('missing', 'not_ready'), ('broken', 'invalid_result'),
                                   ('edited', 'invalid_result'), ('too-big', 'check_unavailable'),
                                   ('exhausted', 'check_unavailable')]:
            mode.write_text(scenario)
            outcome = self.refusal(SCAN, *INPUT, *GRANT)
            check(outcome['state'] == 'failed' and outcome['reason'] == expected, scenario)
            if scenario == 'missing':
                check('worker_unavailable' in outcome['gaps'] and not (home / 'started').exists(),
                      'Ran missing image')
        check(self.count() == baseline, 'Failed checks retained measurements')
        print('PASS denials, malformed and changed inputs, missing image, altered output and bounds')
        self.interrupt(home, mode)
        self.inspect_worker(home, mode)
        mode.write_text('packages')
        self.cli('defense-run', WORKER, '--allow', WORKER)
        profile = json.loads((home / 'profile').read_bytes())
        check(profile[profile.index('--entrypoint'):-1] == ['--entrypoint', '/usr/bin/timeout',
              self.image, '--kill-after=1s', '11s', '/usr/bin/dpkg-query', '--show'] and
              all(flag in profile for flag in ['--pull=never', '--rm', '--network=none', '--read-only',
              '--cap-drop=ALL', '--security-opt=no-new-privileges', '--user=65534:65534',
              '--pids-limit=12', '--memory=160m', '--cpus=1', '--log-driver=none']),
              'Package isolation or deadline mismatch')
        self.removed((home / 'package-cid').read_text().strip())
        check(self.count() == baseline, 'Partial measurement')

    def start_fault(self, home, mode, label, marker):
        mode.write_text(label)
        marker.unlink(missing_ok=True)
        process = subprocess.Popen([CLI, 'defense-run', SCAN, *INPUT, *GRANT], env=self.env,
                                   cwd=self.folder, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        for _ in range(150):
            if marker.exists() and (marker.name != 'cid' or len(marker.read_text().strip()) == 64):
                return process
            time.sleep(0.1)
        process.wait(timeout=35)
        raise RuntimeError('Missing worker marker')

    def interrupt(self, home, mode):
        process = self.start_fault(home, mode, 'interrupt', home / 'started')
        process.terminate()
        process.communicate(timeout=10)
        self.orphan = self.history()[0]
        check(self.orphan['outcome'] is None, 'Interrupted work appeared terminal')

    def inspect_worker(self, home, mode):
        cid = home / 'cid'
        process = self.start_fault(home, mode, 'delay', cid)
        ident = cid.read_text().strip()
        info = json.loads(subprocess.check_output(['docker', 'inspect', ident], env=self.env, timeout=5))[0]
        config, host = info['Config'], info['HostConfig']
        check(info['Image'] == self.image and config['User'] == '65534:65534'
              and host['NetworkMode'] == 'none' and not info['Mounts'] and not host['PortBindings']
              and host['ReadonlyRootfs'] and host['CapDrop'] == ['ALL'] and not host['Privileged']
              and 'no-new-privileges' in host['SecurityOpt'] and host['PidsLimit'] == 12
              and host['Memory'] == 160 * 1024 * 1024 and host['NanoCpus'] == 1000000000
              and host['AutoRemove'] and host['LogConfig']['Type'] == 'none', 'Isolation mismatch')
        stdout, _ = process.communicate(timeout=32)
        check(process.returncode == 1 and json.loads(stdout)['receipt']['outcome']['state'] == 'failed',
              'Delayed worker accepted')
        self.removed(ident)
        print('PASS inspected running worker identity, isolation, resources, delayed input and cleanup')

    def removed(self, ident):
        check(len(ident) == 64 and int(ident, 16), 'Invalid test container identity')
        gone = subprocess.run(['docker', 'inspect', ident], env=self.env, capture_output=True, timeout=5)
        listed = subprocess.check_output(['docker', 'ps', '-aq', '--no-trunc', '--filter', 'id=' + ident],
                                         env=self.env, timeout=5)
        check(gone.returncode != 0 and b'no such' in gone.stderr.lower() and not listed.strip(),
              'Worker left behind')

    def exercise(self):
        self.folder = self.root / 'Trial'
        self.uid = self.start(self.folder)['project']
        self.revision = release(self, self.folder, self.uid, 'r1')
        self.image = json.loads((self.folder / 'scorchkit.lock').read_text())['worker']
        self.formats()
        self.report_contract()
        self.packages()
        self.failures()
        self.cli('down')
        self.cli('up')
        deadline = time.monotonic() + 55
        while True:
            attempts = self.history()
            receipt = next(row for row in attempts if row['ordinal'] == self.orphan['ordinal'])
            if receipt['outcome'] is not None:
                break
            check(time.monotonic() < deadline, 'Stale pending attempt')
            time.sleep(1)
        check(receipt['outcome']['reason'] == 'interrupted', 'Interrupted attempt lost')
        log = (self.folder / '.local/activity.ndjson').read_text()
        check('worker-canary' not in log + json.dumps(attempts) and 'defense-run' in log and
              all(len(line) < 256 for line in log.splitlines()), 'Unbounded or unredacted event')
        print('PASS interrupted host, restart, recovery deadline, redacted audit and retained failures')


if __name__ == '__main__':
    signal.signal(signal.SIGALRM, test_codex.expired)
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as directory:
        fixture = Project(Path(directory).resolve(), Path(sys.argv[1]).resolve(strict=True))
        try:
            fixture.exercise()
        finally:
            fixture.cleanup()
