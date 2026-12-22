"""Public release review lifecycle across two processes and the original project volume."""
import base64
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import uuid

from capabilities import CLI, INPUT, check, release
from worker import GRANT, SCAN, WRAPPER, Project


def request():
    return uuid.uuid4().hex


def inventory(identifier, data, depends=()):
    digest = hashlib.sha256(data).hexdigest() if data is not None else None
    return dict(id=identifier, criterion=dict(kind='inventory_count', format='cyclone_dx', sha256=digest),
                depends_on=list(depends))


def plan(uid, revision, questions, **options):
    doc = dict(schema='scorchkit.release-review/v1', project=uid, revision=revision, policy='rules-1',
               subject='web', goal='release', questions=questions, limit=4, seconds=1800)
    doc.update(options)
    return doc


def controls():
    return [dict(id=k, criterion=dict(kind=k)) for k in ('tenant', 'session', 'audit')]


def step(view, key, name='inventory', args=INPUT):
    return ['review', 'step', '--review', view['review'], '--parent', view['identity'],
            '--question', name, '--request-id', key, *args, *GRANT]


def change(view, action, key, *extra):
    return ['review', action, '--review', view['review'], '--parent', view['identity'],
            '--request-id', key, *extra]


class Ledger(Project):
    def open(self, doc, key=None, fail=False):
        source = self.folder / '.local/plan.json'
        source.write_text(json.dumps(doc))
        return self.cli('review', 'open', source, '--request-id', key or request(), fail=fail)

    def show(self, view):
        return self.cli('review', 'show', '--review', view['review'])

    def invalid(self):
        base = self.inventory
        for doc in [dict(self.plan, project='0' * 32), dict(self.plan, revision='e' * 64),
                    dict(self.plan, policy='rules-2'), dict(self.plan, subject='absent'),
                    dict(self.plan, limit=0), dict(self.plan, seconds=86401),
                    dict(self.plan, questions=[base, base]),
                    dict(self.plan, questions=[dict(base, depends_on=['absent'])]),
                    dict(self.plan, questions=[dict(base, depends_on=['inventory'])]),
                    dict(self.plan, questions=[dict(base, depends_on=['audit']),
                         dict(controls()[2], depends_on=['inventory'])]),
                    dict(self.plan, questions=[dict(base, depends_on=['audit', 'audit']), controls()[2]]),
                    dict(self.plan, questions=[dict(base, depends_on=['other/project'])]),
                    dict(self.plan, questions=[dict(base, proof='worker-canary')]),
                    dict(self.plan, questions=[dict(base, criterion=dict(kind='tenant', approved=True))]),
                    dict(self.plan, goal='worker-canary/unsafe'), dict(self.plan, questions=[[1]])]:
            self.open(doc, fail=True)
        missing = self.open(dict(self.plan, questions=[inventory('unavailable', None),
                            dict(base, depends_on=['unavailable'])]))
        check(missing['stop'] == 'no_new_work' and not missing['ready'] and
              missing['questions'][0]['blocked_by'] == ['unavailable'] and
              missing['questions'][1]['reason'] == 'missing_inventory', 'Missing input or dependency')
        print('PASS scope, shape, missing inputs, malformed and cyclic dependencies')

    def main_flow(self):
        root = request()
        opened = self.open(self.plan, root)
        check(opened['ready'] == ['inventory'] and opened['unresolved'] == 4, 'Unexpected frontier')
        check(self.open(self.plan, root) == dict(opened, replay=True), 'Opening retry changed plan')
        self.open(dict(self.plan, limit=6), root, fail=True)
        pause = change(opened, 'pause', request())
        held = self.cli(*pause)
        check(held['stop'] == 'operator_pause' and held['attempts'] == 0, 'Pause lost')
        check(self.cli(*pause) == dict(held, replay=True), 'Repeated pause changed state')
        self.cli(*change(opened, 'resume', request()), fail=True)
        self.cli(*step(held, request()), fail=True)
        active = self.cli(*change(held, 'resume', request()))
        self.cli(*step(active, request())[:-2], fail=True)
        self.cli(*step(active, request(), 'audit'), fail=True)
        self.cli(*step(active, request(), args=self.second), fail=True)
        check(self.history() == [] and self.show(active) == active, 'Rejected operation had side effects')
        run = step(active, request())
        result = self.cli(*run)
        view = result['view']
        proof = next(row['proof'] for row in view['questions'] if row['id'] == 'inventory')
        check(view['unresolved'] == 3 and view['remaining'] == 3 and view['stop'] == 'no_new_work'
              and not view['ready'] and proof['citation'] == result['result']['citation']
              and proof['position'] == 1 and len(proof['run']) == len(proof['ledger']) == 64,
              'Receipt overclaim')
        check([q['reason'] for q in view['questions'] if q['id'] != 'inventory'] ==
              ['missing_audit_control', 'missing_session_control', 'missing_tenant_control'], 'Control gaps')
        self.cli(*step(active, request()), fail=True)
        self.cli(*step(view, request()), fail=True)
        self.cli('down')
        self.cli('up')
        check(root in self.cli('review', 'list')['reviews'], 'No review ID after restart')
        check(view == self.show(view), 'Restart lost release view')
        check(self.cli(*run) == dict(result, replay=True) and self.count() == 1, 'Duplicate dispatch')
        print('PASS authority, exact retry, read after restart, three gaps and one proof')

    def frontier(self):
        more = inventory('next', self.other)
        dependent = dict(more, depends_on=['inventory'])
        view = self.open(dict(self.plan, questions=[dependent, self.inventory], limit=1))
        check(view['ready'] == ['inventory'], 'Dependent was ready')
        self.cli(*step(view, request(), 'next', self.second), fail=True)
        result = self.cli(*step(view, request()))['view']
        check(result['remaining'] == 0 and result['stop'] == 'attempt_limit' and not result['ready'],
              'Call budget not durable')
        self.cli(*step(result, request(), 'next', self.second), fail=True)
        expiring = self.open(dict(self.plan, questions=[self.inventory], seconds=1))
        time.sleep(1.1)
        self.cli(*step(expiring, request()), fail=True)
        check(self.show(expiring)['stop'] == 'deadline_reached', 'Expired work allowed')
        active = self.open(dict(self.plan, questions=[more, self.inventory], limit=2))
        check(active['ready'] == ['inventory', 'next'], 'Unstable order')
        before = self.count()
        def run(key):
            return subprocess.run([CLI, *step(active, key)], cwd=self.folder, env=self.env,
                                  capture_output=True, timeout=40).returncode
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            codes = list(pool.map(run, (request(), request())))
        after = self.show(active)
        check(sorted(codes) == [0, 1] and self.count() == before + 1 and after['ready'] == ['next'],
              'Concurrent double execution')
        final = self.cli(*step(after, request(), 'next', self.second))['view']
        check(final['stop'] == 'criteria_satisfied' and final['attempts'] == 2 and not final['ready'],
              'Criteria not recorded')
        print('PASS stable order, limits, deadline, dependency, concurrency and terminal decision')

    def late(self):
        empty = self.open(dict(self.plan, questions=controls(), seconds=1))
        view = self.open(dict(self.plan, questions=[self.inventory], seconds=4))
        count = self.count()
        data = (self.folder / INPUT[1]).read_bytes()
        proof = next(r['outcome']['evidence'] for r in self.history()
                     if r['attempt']['scope']['inventory'] == hashlib.sha256(data).hexdigest())
        context = dict(session=request(), image=json.loads((self.folder / 'scorchkit.lock').read_text())['worker'],
                       present=True, grants=[SCAN], format='cyclone_dx',
                       inventory=hashlib.sha256(data).hexdigest(), report=None)
        binding = self.service(action='capabilities', context=context)['binding']
        def start(review):
            key = dict(request=request(), binding=binding)
            work = dict(question='inventory', review=review['review'], parent=review['identity'])
            self.service(action='worker', operation=dict(kind='begin', name=SCAN, context=context,
                                                          work=work, **key))
            return key
        key = start(view)
        time.sleep(4.1)
        end = self.service(action='worker', operation=dict(kind='finish', **key,
            result=dict(kind='application', evidence=proof, input=base64.b64encode(data).decode())))
        expired = self.show(view)
        check(end['receipt']['outcome']['state'] == 'failed' and expired['stop'] == 'deadline_reached'
              and expired['attempts'] == 1 and expired['unresolved'] == 1 and self.count() == count,
              'Late worker committed evidence')
        blocked = self.show(empty)
        check(blocked['expired'] and blocked['stop'] == empty['stop'] == 'no_new_work', 'Stop reason lost')
        fresh = self.open(dict(self.plan, questions=[self.inventory], goal='transient'))
        self.service(action='worker', operation=dict(kind='finish', **start(fresh),
            result=dict(kind='failed', reason='check_unavailable')))
        stopped = self.show(fresh)
        check(stopped['stop'] == 'no_new_work' and stopped['questions'][0]['can_link'], 'Missing recovery')
        self.cli(*step(stopped, request()), fail=True)
        new = self.cli('defense-run', SCAN, *INPUT, *GRANT)['receipt']['attempt']['request']
        linked = self.cli(*change(stopped, 'link', request(), '--question', 'inventory', '--worker', new))
        check(linked['stop'] == 'criteria_satisfied' and linked['attempts'] == 1 and
              linked['history'][-1]['action']['receipt'], 'Could not use new verified receipt')
        print('PASS expiration during acquisition, durable stop reason and later verified input')

    def prior(self):
        before = self.cli('defense-run', SCAN, *INPUT, *GRANT)
        worker = before['receipt']['attempt']['request']
        view = self.open(dict(self.plan, questions=[self.inventory], goal='prior'))
        count = self.count()
        def link(key):
            return change(view, 'link', request(), '--question', 'inventory', '--worker', key)
        self.cli(*link(request()), fail=True)
        linked = self.cli(*link(worker))
        check(linked['stop'] == 'criteria_satisfied' and linked['attempts'] == 0 and
              self.count() == count and linked['questions'][0]['proof']['request'] == worker, 'Link error')
        other = self.open(dict(self.plan, questions=[self.inventory], subject='api', goal='other'))
        linked_other = self.cli(*change(other, 'link', request(), '--question', 'inventory', '--worker', worker))
        for observed in (linked, linked_other):
            proof = observed['questions'][0]['proof']
            check(proof['scope'] == 'selected_bytes' and proof['subject_association'] ==
                  observed['subject_association'] == 'declared', 'Unsupported component attribution')
        print('PASS retained evidence, declared subject boundaries and unknown producer rejection')
        return worker

    def lost_host(self):
        opened = self.open(dict(self.plan, questions=[self.inventory], goal='recovery', limit=2))
        tools = self.root / 'tools'
        tools.mkdir()
        binary = tools / 'docker'
        binary.write_text(WRAPPER)
        binary.chmod(0o700)
        home = Path(self.env['HOME'])
        (home / 'mode').write_text('interrupt')
        fixture = dict(self.env, PATH=str(tools) + ':' + self.env['PATH'])
        child = subprocess.Popen([CLI, *step(opened, request())], cwd=self.folder, env=fixture,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        for _ in range(180):
            if (home / 'started').exists():
                break
            time.sleep(0.1)
        check((home / 'started').exists(), 'Missing launch')
        child.terminate()
        child.communicate(timeout=10)
        pending = self.show(opened)
        check(pending['stop'] == 'in_progress' and pending['attempts'] == 1, 'Reservation lost')
        self.cli(*step(pending, request()), fail=True)
        self.cli('down')
        self.cli('up')
        end = time.monotonic() + 55
        while True:
            recovered = self.show(opened)
            if not recovered['pending']:
                break
            check(time.monotonic() < end, 'Did not reconcile')
            time.sleep(1)
        check(recovered['stop'] == 'interrupted' and recovered['remaining'] == 1, 'Interruption lost')
        again = self.cli(*change(recovered, 'resume', request()))
        done = self.cli(*step(again, request()))['view']
        check(done['attempts'] == 2 and done['stop'] == 'criteria_satisfied', 'Recovery allowance')
        print('PASS interrupted client, restart, bounded resume and accepted history')

    def exercise(self):
        self.folder = self.root / 'Release'
        self.uid = uid = self.start(self.folder)['project']
        path = self.folder / '.local/two.json'
        path.write_text(json.dumps(dict(schema='scorchkit.footprint/v1', project=uid, release='r1',
                        policy='rules-1', components=[dict(id='web'), dict(id='api')])))
        args = [path, '--parent', 'initial']
        preview = self.cli('footprint', 'preview', *args)
        rev = self.cli('footprint', 'apply', *args, '--approval', preview['approval'])['identity']
        data = (self.folder / INPUT[1]).read_bytes()
        self.other = data + b' '
        (self.folder / '.local/other.json').write_bytes(self.other)
        self.second = ['--input', '.local/other.json', *INPUT[2:]]
        self.inventory = inventory('inventory', data)
        self.plan = plan(uid, rev, [*controls(), self.inventory])
        self.invalid()
        self.main_flow()
        self.frontier()
        self.late()
        prior = self.prior()
        self.lost_host()
        old = self.open(dict(self.plan, goal='stale'))
        new = release(self, self.folder, uid, 'r2', rev)
        check(self.show(old)['stop'] == 'release_changed', 'Superseded work eligible')
        self.cli(*step(old, request()), fail=True)
        latest = self.open(dict(self.plan, revision=new))
        self.cli(*change(latest, 'link', request(), '--question', 'inventory', '--worker', prior), fail=True)
        audit = (self.folder / '.local/activity.ndjson').read_text()
        check('worker-canary' not in audit and 'review-step' in audit and 'failed' in audit,
              'Missing or unsafe review audit')
        print('PASS release change, old evidence rejection and fixed audit events')
        # Saturate only the disposable project with valid copies of one existing record.
        sql = ('INSERT INTO review.events (record,checksum) SELECT record,checksum FROM '
               '(SELECT record,checksum FROM review.events ORDER BY sequence LIMIT 1) sample '
               'CROSS JOIN generate_series(1,512-(SELECT count(*) FROM review.events))')
        subprocess.run(['docker', 'compose', '--env-file', '/dev/null', '-p', 'sk' + uid,
                        'exec', '-T', 'db', 'psql', '-X', '-U', 'postgres', '-v', 'ON_ERROR_STOP=1',
                        '-c', sql], cwd=self.folder, env=dict(self.env, PROJECT_ID=uid),
                       timeout=30, check=True, capture_output=True)
        full = self.show(latest)
        check(full['stop'] == 'application_history_full' and not full['ready'] and self.count() == 512,
              'Advertised work without storage')
        self.cli(*step(full, request()), fail=True)
        print('PASS real project observation ceiling and inactive frontier')


if __name__ == '__main__':
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as directory:
        fixture = Ledger(Path(directory).resolve(), Path(sys.argv[1]).resolve(strict=True))
        try:
            fixture.exercise()
        finally:
            fixture.cleanup()
