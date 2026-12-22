"""Exercise the private footprint through two disposable projects and actual 1.2 rollback."""
import base64
import concurrent.futures
import fcntl
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time

from acceptance import CLI, EXAMPLE, Installation, check


class Footprints(Installation):
    def compose(self, *args):
        return dict(args=['docker', 'compose', '--env-file', '/dev/null', '--project-name',
                          'sk' + self.uid, *args], cwd=self.folder,
                    env=dict(self.env, PROJECT_ID=self.uid))

    def fixture_sql(self, sql):
        subprocess.run(**self.compose('exec', '-T', 'db', 'psql', '-X', '-U', 'postgres',
                                      '-v', 'ON_ERROR_STOP=1', '-c', sql),
                       timeout=15, check=True, capture_output=True)

    def submit(self, proposal):
        data, preview = proposal
        request = dict(action='footprint', operation=dict(
            kind='apply', input=base64.b64encode(data).decode(),
            parent=preview['snapshot']['parent'], approval=preview['approval']))
        return subprocess.run(**self.compose('exec', '-T', 'engine', 'scorchkit-runtime', 'request'),
                              input=json.dumps(request), text=True, capture_output=True, timeout=20)

    def cli(self, *args, **options):
        return self.run(self.folder, 'footprint', *args, **options)

    def preview(self, doc, parent='initial'):
        data = json.dumps(doc).encode()
        self.source.write_bytes(data)
        preview = self.cli('preview', self.source, '--parent', parent)
        check(preview['state'] == 'preview' and preview['valid_seconds'] == 300, 'Missing preview')
        return data, preview

    def rejection_cases(self, doc, other):
        self.run(other, 'footprint', 'preview', self.source, '--parent', 'initial', fail=True)
        with (self.folder / '.local/lock').open('rb') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.cli('show', fail=True)
            event = json.loads((self.folder / '.local/activity.ndjson').read_bytes().splitlines()[-1])
            check(event['action'] == 'footprint-show' and event['state'] == 'failed', 'Unaudited contention')
        data = self.source.read_bytes()
        for invalid in [
                data.replace(b'"api"', b'"api","\\u0069d":"api"', 1),
                json.dumps(dict(doc, components=[['api', None], ['web', None]])).encode(),
                json.dumps(dict(doc, components=[dict(id='web'), dict(id='web')])).encode(),
                json.dumps(dict(doc, deployment=dict(id='staging', build='missing'))).encode(),
                json.dumps(dict(doc, inventory=dict(doc['inventory'], position=3))).encode(),
                json.dumps(dict(doc, policy='private/path-canary')).encode(),
                json.dumps(dict(doc, approved=True)).encode(), data.ljust(16385)]:
            self.source.write_bytes(invalid)
            self.cli('preview', self.source, '--parent', 'initial', fail=True)
        self.source.write_bytes(data)
        marker = self.folder / '.scorchkit/storage.json'
        original = marker.read_bytes()
        try:
            marker.write_bytes((other / '.scorchkit/storage.json').read_bytes())
            self.cli('preview', self.source, '--parent', 'initial', fail=True)
        finally:
            marker.write_bytes(original)
        self.fixture_sql("UPDATE review.footprint_previews SET expires=clock_timestamp()")
        check(self.submit((data, self.expiring)).returncode != 0, 'Expired preview admitted')
        denial = subprocess.run([CLI, 'footprint', 'apply', self.source, '--parent', 'initial',
                                 '--approval', self.expiring['approval']], cwd=self.folder,
                                env=self.env, capture_output=True, text=True, timeout=30)
        check(denial.returncode == 1 and 'expired' in denial.stderr and not denial.stdout
              and 'canary' not in denial.stderr, 'No safe approval diagnostic')
        check(self.cli('show')['state'] == 'unknown', 'Partial footprint')

    def interrupt(self):
        audit = self.folder / '.local/activity.ndjson'
        before = audit.stat().st_size
        with subprocess.Popen(**self.compose('exec', '-T', 'db', 'psql', '-X', '-U', 'postgres',
                                             '-c', 'SELECT pg_advisory_lock(9401), pg_sleep(3)'),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as holder:
            time.sleep(0.5)
            with subprocess.Popen([CLI, 'footprint', 'preview', self.source, '--parent', 'initial'],
                                  cwd=self.folder, env=self.env, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE) as proc:
                stop = time.monotonic() + 5
                while audit.stat().st_size == before and time.monotonic() < stop:
                    time.sleep(0.02)
                check(audit.stat().st_size > before, 'No preview audit intent')
                proc.send_signal(signal.SIGINT)
                out, _ = proc.communicate(timeout=10)
                check(proc.returncode == 130 and not out, 'Expected interruption')
            holder.communicate(timeout=10)
            check(holder.returncode == 0, 'Could not reserve the fixture lock')
        check(json.loads(audit.read_bytes().splitlines()[-1])['state'] == 'failed', 'Lost interruption')
        check(self.cli('show')['state'] == 'unknown', 'Interrupted preview accepted')

    def exercise(self, old):
        folder = self.folder = self.root / 'one'
        other = self.root / 'two'
        self.source = folder / 'private-file-canary.json'

        def legacy(*args):
            return self.run(folder, *args, executable=old)

        self.run(self.root, 'init', folder.name, executable=old)
        self.created.append(folder)
        self.uid = legacy('up')['project']
        row = legacy('observe', '--format', 'cyclone_dx', EXAMPLE / 'fixtures/inventory.json')['latest']
        history = legacy('history')
        backup = self.root / 'saved.json'
        checksum = legacy('backup', backup)['sha256']
        legacy('down')
        check(self.run(folder, 'upgrade')['changed'], 'Expected an opt-in upgrade')
        check(self.run(folder, 'up')['project'] == self.uid, 'Changed project')
        empty = self.cli('show')
        check(empty['state'] == 'unknown' and self.run(folder, 'history') == history, 'Legacy data lost')
        destination = self.start(other)['project']
        self.run(other, 'restore', backup, '--sha256', checksum)
        check(self.run(other, 'history')['records'] == history['records'], 'Restore changed evidence')
        print('PASS upgraded actual 1.2 and restored original inventory in a separate project', flush=True)

        doc = dict(schema='scorchkit.footprint/v1', project=self.uid, release='winter-canary',
                   policy='rules-1', components=[dict(id='api', source='a' * 40), dict(id='web')],
                   build=dict(id='one', components=['api', 'web']),
                   deployment=dict(id='east', environment='staging', build='one'),
                   inventory=dict(position=1, citation=row['citation'], sha256=row['sha256'], build='one'))
        check(self.preview(doc)[1]['snapshot']['links']['inventory_digest'] == 'declared',
              'Legacy origin upgraded to a local measurement')
        self.source.write_text(json.dumps(dict(doc, project=destination)))
        imported = self.run(other, 'footprint', 'preview', self.source, '--parent', 'initial')
        check(imported['snapshot']['links']['inventory_digest'] == 'declared', 'Imported authority')
        observed = self.run(folder, 'observe', '--format', 'cyclone_dx', EXAMPLE / 'fixtures/inventory.json')
        check(observed['latest'] == row, 'Fresh observation changed inventory')
        history = self.run(folder, 'history')
        check(history['records'] == [row, row], 'Lost one of two identical observations')
        doc['inventory']['position'] = 2
        _, self.expiring = self.preview(doc)
        self.rejection_cases(doc, other)
        self.interrupt()
        missing = dict(doc)
        for key in ('deployment', 'inventory', 'build'):
            del missing[key]
        check(self.preview(missing)[1]['snapshot']['links']['release_build'] == 'unknown', 'Inferred build')
        conflict = dict(doc, inventory=dict(doc['inventory'], sha256='f' * 64))
        check(self.preview(conflict)[1]['snapshot']['links']['inventory_digest'] == 'conflicting',
              'Wrong digest trusted')
        data, preview = self.preview(doc)
        check(self.cli('show') == empty, 'Preview changed history')
        operation = ['apply', self.source, '--parent', 'initial', '--approval', preview['approval']]
        self.source.write_bytes(data + b' ')
        self.cli(*operation, fail=True)
        self.source.write_bytes(data)
        first = self.cli(*operation)
        parent = first['identity']
        check(parent == preview['identity'] and self.cli(*operation) == first, 'Non-idempotent acceptance')
        links = first['snapshot']['links']
        check(links['inventory_digest'] == 'corroborated' and links['inventory_build'] == 'declared'
              and links['components'][1]['source'] == 'unknown', 'Evidence overstatement')
        screen = subprocess.check_output([CLI, 'footprint', 'show', '--text'], cwd=folder,
                                         env=self.env, text=True, timeout=30)
        check(all(s in screen for s in (self.uid, parent, 'api', 'web', 'a' * 40, 'one', 'staging',
                                        'east', 'rules-1', 'unknown', 'corroborated', 'declared')),
              'Terminal differs from JSON')
        print('PASS private readback, explicit evidence, limits, scope, expiry and interruption', flush=True)

        before = self.cli('show')
        options = [self.preview(dict(doc, deployment=dict(doc['deployment'], id=name)), parent)
                   for name in ('south', 'west')]
        check(self.cli('show') == before, 'Preview modified the accepted revision')
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(self.submit, options))
        check(sum(p.returncode == 0 for p in results) == 1, 'Competing writes admitted')
        winner = next(i for i, p in enumerate(results) if not p.returncode)
        accepted = json.loads(results[winner].stdout)
        check(json.loads(self.submit(options[winner]).stdout) == accepted, 'Retry diverged')
        stale = self.submit(options[1 - winner])
        check(stale.returncode != 0 and 'footprint-denied parent' in stale.stderr, 'Missing stale rejection')
        original_log = subprocess.check_output(**self.compose('logs', 'engine'), text=True, timeout=10)
        for outcome in ('true', 'false'):
            check('footprint action=apply accepted=' + outcome in original_log, 'Missing engine audit')
        self.run(folder, 'down')
        legacy('rollback')
        legacy('up')
        check(legacy('history') == history, 'Rollback damaged history')
        legacy('down')
        self.run(folder, 'upgrade')
        self.run(folder, 'up')
        view = self.cli('show', '--since', parent)
        check(view['history'] == [parent, accepted['identity']] and set(view['changes']) == {'deployment'}
              and view['snapshot'] == accepted['snapshot'], 'Incorrect deployment diff')
        check(self.cli('show', '--at', parent)['snapshot'] == first['snapshot'], 'Lost first release')
        self.cli(*operation, fail=True)  # The file still contains the last competing deployment.
        self.source.write_bytes(data)
        check(self.cli(*operation) == first and self.cli('show') == view, 'Retry rewound latest')
        self.cli('show', '--at', 'f' * 64, fail=True)
        check(self.run(other, 'footprint', 'show')['state'] == 'unknown', 'Mixed project histories')
        check(self.run(folder, 'history') == history, 'Changed legacy observation')
        log = (folder / '.local/activity.ndjson').read_text()
        states = {json.loads(line)['state'] for line in log.splitlines() if 'footprint-apply' in line}
        check(states == {'requested', 'complete', 'failed'}, 'Missing audit states')
        log += original_log
        log += subprocess.check_output(**self.compose('logs', 'engine'), text=True, timeout=10)
        check(all(value not in log for value in ('canary', str(self.root), preview['approval'],
                                                 row['citation'])), 'Audit exposed private data')
        self.fixture_sql("UPDATE review.footprints SET approval_hash=repeat('0',64) WHERE revision=1")
        self.cli('show', fail=True)
        print('PASS one successor, replay, rollback, restart, history and audit redaction', flush=True)

        third = self.root / 'three'
        uid = self.start(third)['project']
        self.source.write_text(json.dumps(dict(missing, project=uid)))
        proposal = self.run(third, 'footprint', 'preview', self.source, '--parent', 'initial')
        self.run(third, 'footprint', 'apply', self.source, '--parent', 'initial',
                 '--approval', proposal['approval'])
        self.run(third, 'restore', backup, '--sha256', checksum, fail=True)
        check(self.run(third, 'history')['records'] == [], 'Restored into a nonempty project')
        print('PASS declaration alone prevents legacy restore into nonempty project', flush=True)


if __name__ == '__main__':
    os.umask(0o077)
    previous = Path(sys.argv[2]).resolve(strict=True)
    check(subprocess.check_output([previous, '--version'], text=True, timeout=10).strip()
          == 'scorchkit-project 1.2.0', 'Supply the trusted 1.2.0 CLI')
    with tempfile.TemporaryDirectory(prefix='sk-footprint-') as tmp:
        test = Footprints(Path(tmp).resolve(), Path(sys.argv[1]).resolve(strict=True))
        try:
            test.exercise(previous)
        finally:
            test.cleanup()
