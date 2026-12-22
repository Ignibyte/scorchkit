"""Run the packaged assignment interface against an isolated project and real worker."""
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import shlex
import signal
import subprocess
import sys
import tempfile
import time

from capabilities import CLI, check, invoke, send
from ledger import Ledger, INPUT, controls, inventory, plan, release, request, step
from worker import GRANT, SCAN

CHECK = ['--question', 'inventory', *INPUT, *GRANT]


def grant(role='build', **changes):
    data = dict(role=role, limit=1, question='inventory', seconds=600, check=True, delegate=False)
    if role == 'close':
        data.update(limit=0, question=None, check=False)
    return dict(kind='delegate', grant=dict(data, **changes))


def authority(name):
    return '.local/' + name + '.json'


@contextmanager
def connected(project, name, *args):
    client = subprocess.Popen([CLI, 'managed', 'mcp', '--authority', authority(name), *args],
                              cwd=project.folder, env=project.env, text=True, stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        signal.alarm(100)
        send(client, 'initialize', protocolVersion='2025-06-18')
        send(client, 'notifications/initialized')
        listing = send(client, 'tools/list')['result']
        check(listing['_meta']['scorchkit/enforcement']['trusted_hook'] is False, 'Unverified hook')
        yield client, [t['name'] for t in listing['tools']]
    finally:
        signal.alarm(0)
        client.stdin.close()
        client.wait(timeout=20)
        check(client.returncode == 0 and 'private-canary' not in client.stderr.read(), 'Managed server error')


def call(client, name):
    return invoke(client, 'assignment_' + name)['result']['structuredContent']


def verify(data, reason):
    check(data['decision'] == ('allowed' if reason == 'accepted' else 'denied') and
          data['reason'] == reason, f'Expected {reason}, got {data.get("reason")}')
    return data


class Managed(Ledger):
    def setup(self):
        self.folder = self.root / 'Trial'
        self.uid = self.start(self.folder)['project']
        self.rev = release(self, self.folder, self.uid, 'r1')
        self.data = (self.folder / INPUT[1]).read_bytes()
        self.question = inventory('inventory', self.data)

    def auth(self, name):
        return json.loads((self.folder / authority(name)).read_text())

    def protected(self, owner='manager', questions=None, **options):
        opened = self.open(plan(self.uid, self.rev, questions or [self.question], **options))
        result = self.cli('managed', 'start', '--review', opened['review'], '--parent',
                          opened['identity'], '--request-id', request(), '--issue', authority(owner))
        check(result['view']['role'] == 'manager', 'Missing owner')
        return opened

    def bound(self, name, *args, reason='accepted', payload=None):
        proc = subprocess.run([CLI, 'managed', *args, '--authority', authority(name)], env=self.env,
                              cwd=self.folder, text=True, capture_output=True, input=payload, timeout=65)
        check(proc.returncode in (0, 1) and proc.stdout and
              'private-canary' not in proc.stdout + proc.stderr, 'Unexpected reply ' + proc.stderr[:180])
        data = json.loads(proc.stdout)
        check(proc.returncode == (0 if data['decision'] == 'allowed' else 1), 'Bad exit status')
        return verify(data, reason) if reason else data

    def act(self, name, action, issue=None, key=None, reason='accepted'):
        path = self.folder / '.local/selected.json'
        path.write_text(json.dumps(action))
        args = ['--issue', authority(issue)] if issue else []
        return self.bound(name, 'act', path, '--request-id', key or request(), *args, reason=reason)

    def direct(self, auth, op, key=None, reason='accepted'):
        answer = self.service(action='managed', request=key or request(), auth=auth, operation=op)
        return verify(answer, reason)

    def view(self, name):
        return self.bound(name, 'show')['view']

    def hierarchy(self):
        opened = self.protected(limit=1)
        self.cli('review', 'show', '--review', opened['review'], fail=True)
        self.cli(*step(opened, request()), fail=True)
        check(opened['review'] not in self.cli('review', 'list')['reviews'], 'Unbound review index')
        auth = self.auth('manager')
        show = dict(kind='show')
        for altered, reason in [(None, 'assignment_required'), (dict(auth, project=request()), 'invalid_binding'),
                                (dict(auth, plan='a' * 64), 'old_plan'),
                                (dict(auth, key='0' * 64), 'wrong_principal')]:
            answer = self.direct(altered, show, reason=reason)
            check('view' not in answer, 'Unbound read')
        self.act('manager', grant(delegate=True), 'parent')
        self.act('manager', grant(), 'peer')
        self.act('parent', grant('evidence', seconds=400), 'child')
        self.act('child', grant(seconds=60), 'extra', reason='delegation_denied')
        self.act('parent', grant(limit=2), 'more', reason='grant_expansion')
        self.act('manager', grant(role='session'), 'wrong', reason='role_not_permitted')
        check(not (self.folder / authority('wrong')).exists(), 'Issued a rejected assignment')
        self.bound('peer', 'audit', reason='manager_required')
        self.direct(dict(self.auth('peer'), assignment=self.auth('child')['assignment']),
                    show, reason='wrong_principal')
        self.direct(auth, dict(kind='submit', text='private-canary', success=True), reason='invalid_action')
        self.act('parent', dict(kind='revoke', target=self.auth('peer')['assignment']),
                 reason='outside_assignment')
        stop = dict(kind='notice', host='claude', turn='a' * 64, event='child_stop')
        self.act('child', stop)
        check(self.act('child', stop)['replay'], 'Repeated child exit')
        close = dict(kind='close')
        early = self.act('manager', close, reason='requirements_unmet')
        same = self.direct(auth, close, reason='requirements_unmet')
        with connected(self, 'manager') as (client, tools):
            check('assignment_close' in tools and 'assignment_check' not in tools, 'Wrong scope')
            via = call(client, 'close')
            check(same == early == via and {g['reason'] for g in early['requirements']} ==
                  {'reply_required', 'proof_required', 'deliverable_required', 'independent_close_required'},
                  'Unequal closure requirements')
        with connected(self, 'child', *CHECK) as (client, tools):
            check('assignment_check' in tools and 'assignment_close' not in tools, 'Child tools')
            verify(call(client, 'submit'), 'proof_required')
        self.act('manager', dict(kind='pause'))
        self.act('child', dict(kind='resume'), reason='paused')
        with connected(self, 'manager', *CHECK) as (client, names):
            check('assignment_check' not in names, 'Paused work was ready')
            verify(call(client, 'resume'), 'accepted')
            check('assignment_check' in {row['name'] for row in send(client, 'tools/list')['result']['tools']},
                  'Observation failure blocked resume')
        check(self.view('manager')['shared_remaining'] == 1, 'Bad budget')
        print('PASS private scope, delegated subset, hierarchy, no-hook CLI, MCP and direct decisions')
        return opened

    def race(self, opened):
        executions = {name: ['step', *CHECK, '--parent', opened['identity'], '--request-id', request()]
                      for name in ('child', 'peer')}
        def run(name):
            return self.bound(name, *executions[name], reason=None)
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = dict(zip(executions, pool.map(run, executions)))
        winners = [k for k, v in results.items() if 'result' in v]
        check(len(winners) == 1, 'Wrong execution count ' + str([v.get('reason') for v in results.values()]))
        winner = winners[0]
        other = next(n for n in executions if n != winner)
        result = results[winner]
        check(run(winner) == dict(result, replay=True), 'Retry changed measurement')
        check(self.count() == 0 and not self.history(), 'Unbound access to assigned evidence')
        proof = self.view(winner)['questions'][0]['proof']
        check(proof['packages'] == 2 and proof['assignment'] == self.auth(winner)['assignment'] and
              self.view(other)['questions'][0]['proof'] is None, 'Wrong receipt visibility')
        action = dict(kind='submit', question='inventory', worker=proof['request'], citation=proof['citation'])
        self.act(other, action, reason='proof_required')
        self.act(winner, dict(action, citation='f' * 64), reason='proof_required')
        self.act('manager', dict(kind='revoke', target=self.auth('peer' if other == 'peer' else
                 'parent')['assignment']))
        self.bound(other, 'show', reason='revoked')
        if winner == 'child':
            self.act('parent', action, reason='child_reply_required')
        self.cli('down')
        self.cli('up')
        with connected(self, winner, '--host', 'omp', *CHECK) as (client, tools):
            check('assignment_check' not in tools, 'Exhausted work visible')
            view = call(client, 'status')['view']
            check(view['shared_remaining'] == 0 and not view['reply'], 'Unexpected reply after disconnect')
            verify(call(client, 'submit'), 'accepted')
            check(call(client, 'submit')['replay'], 'Duplicate reply')
        if winner == 'child':
            self.act('parent', action)
        self.act('manager', dict(kind='close'), reason='requirements_unmet')
        self.act('manager', grant('close'), 'closer')
        self.act('manager', dict(kind='attest', digest='0' * 64), reason='independent_close_required')
        self.act('closer', dict(kind='attest', digest='0' * 64), reason='closing_prerequisites')
        with connected(self, 'closer', '--host', 'codex') as (client, tools):
            check('assignment_attest' in tools, 'Closing tool absent')
            verify(call(client, 'attest'), 'closing_prerequisites')
            check(call(client, 'status')['view']['closing_digest'], 'No snapshot')
            verify(call(client, 'attest'), 'accepted')
        key = request()
        end = self.act('manager', dict(kind='close'), key=key)
        check(end['view']['status'] == 'completed' and self.act('manager', dict(kind='close'), key=key)
              ['replay'], 'Missing completed state or retry')
        audit = self.bound('manager', 'audit')['events']
        check(sum(r['operation'] == 'worker_finish' and r['decision'] == 'allowed' for r in audit) == 1
              and any(r['reason'] == 'invalid_action' and r['assignment'] ==
                      self.auth('manager')['assignment'] for r in audit)
              and any(r['operation'] == 'submit' and r['assignment'] == proof['assignment']
                      and r['parent'] and r['revision'] == self.rev and r['reason'] == 'accepted' for r in audit)
              and all(v not in json.dumps(audit) for v in
                      ['private-canary', self.auth(winner)['key'], str(self.root)]), 'Audit mismatch')
        print('PASS last attempt race, scoped proof, restart, reply, independent close, retry and redacted audit')
        return result['receipt']['outcome']['evidence']

    def interruption(self):
        self.protected('lead', [self.question, *controls()], limit=2)
        self.act('lead', grant(seconds=1), 'short')
        time.sleep(1.1)
        self.bound('short', 'show', reason='expired')
        self.act('lead', dict(kind='revoke', target=self.auth('short')['assignment']))
        self.act('lead', grant(), 'prior')
        self.act('lead', dict(kind='reassign', target=self.auth('prior')['assignment']), 'next')
        self.bound('prior', 'show', reason='revoked')
        session = request()
        path = self.folder / '.local/session'
        path.write_text(session)
        for host in ('codex', 'claude', 'omp'):
            config = self.cli('managed', 'config', '--host', host, '--authority', authority('next'),
                              '--session-file', path)
            check(config['trusted_hook'] is False, 'Unverified availability')
            event = dict(cwd=str(self.folder), hook_event_name='Stop', session_id=session,
                         turn_id='private-canary', exit_code=0)
            command = shlex.split(config['callback'])
            def hook(raw, argv=command):
                return subprocess.run(argv, cwd=self.folder, env=self.env, input=json.dumps(raw), text=True,
                                      capture_output=True, timeout=20)
            changed = list(command)
            changed[changed.index('--pin') + 1] = '0' * 64
            check(hook(event, changed).returncode == 1 and
                  hook(dict(event, session_id=request())).returncode == 1 and
                  hook(dict(event, cwd='/other')).returncode == 1, 'Unbound callback')
            check(hook(event).returncode == 0 and hook(event).returncode == 0, 'Rejected event replay')
            if host == 'claude':
                self.cli('down')
                self.cli('up')
            conflict = hook(dict(event, hook_event_name='Interrupt'))
            check(conflict.returncode == 1 and json.loads(conflict.stdout)['reason'] == 'conflicting_notice',
                  'Conflicting event accepted')
        view = self.view('next')
        check(len(view['notices']) == 3 and not view['reply'] and view['shared_remaining'] == 2,
              'Unverified completion')
        altered = self.folder / '.local/different'
        altered.write_bytes(self.data + b' ')
        self.bound('next', 'step', '--parent', view['head'], '--request-id', request(), '--question',
                   'inventory', '--input', altered, *INPUT[2:], *GRANT, reason='invalid_step')
        result = self.act('lead', dict(kind='end_with_gaps'))['view']
        check(result['status'] == 'ended_with_gaps' and result['shared_remaining'] == 2 and
              {r['question'] for r in result['requirements'] if 'question' in r} ==
              {'inventory', 'session', 'tenant', 'audit'}, 'Lost gaps')
        print('PASS expiry, reassignment, conflicting observations, changed launcher and named gaps')

    def late(self, proof):
        view = self.protected('coordinator', limit=2)
        self.act('coordinator', grant(delegate=True), 'supervisor')
        self.act('supervisor', grant('evidence', seconds=300), 'reviewer')
        actor = self.auth('reviewer')
        context = dict(session=request(), image=json.loads((self.folder / 'scorchkit.lock').read_text())['worker'],
                       present=True, grants=[SCAN], format='cyclone_dx',
                       inventory=hashlib.sha256(self.data).hexdigest(), report=None)
        binding = self.service(action='capabilities', context=context)['binding']
        def begin(name):
            key = request()
            work = dict(question='inventory', review=view['review'], parent=view['identity'],
                        assignment=actor['assignment'])
            self.direct(actor, dict(kind='worker', operation=dict(kind='begin', name=SCAN,
                        context=context, work=work, request=key, binding=binding)), key, name)
            return key
        key = begin('accepted')
        self.act('coordinator', dict(kind='revoke', target=self.auth('supervisor')['assignment']))
        begin('revoked')
        operation = dict(kind='finish', binding=binding, request=key,
                         result=dict(kind='application', evidence=proof, input=base64.b64encode(self.data).decode()))
        self.direct(actor, dict(kind='worker', operation=operation), key, 'revoked')
        self.direct(self.auth('coordinator'), dict(kind='worker', operation=operation), key, 'invalid_step')
        held = self.view('coordinator')
        check(held['shared_remaining'] == 1 and not held['questions'][0]['proof'] and not self.count(),
              'Late result entered history')
        self.act('coordinator', dict(kind='end_with_gaps'), reason='pending_attempt')
        print('PASS parent revocation during worker, late receipt and wrong actor')

    def multiple(self, proof):
        extra = self.data + b' '
        file = self.folder / '.local/second'
        file.write_bytes(extra)
        opened = self.protected('owner', [self.question, inventory('other', extra)], limit=2)
        self.act('owner', grant(), 'producer')
        auth = self.auth('producer')
        context = dict(session=request(), image=json.loads((self.folder / 'scorchkit.lock').read_text())['worker'],
                       present=True, grants=[SCAN], format='cyclone_dx',
                       inventory=hashlib.sha256(self.data).hexdigest(), report=None)
        binding = self.service(action='capabilities', context=context)['binding']
        work = dict(question='inventory', review=opened['review'], parent=opened['identity'],
                    assignment=auth['assignment'])
        key = request()
        self.direct(auth, dict(kind='worker', operation=dict(kind='begin', request=key, name=SCAN,
                    context=context, binding=binding, work=work)), key)
        result = dict(kind='application', evidence=proof, input=base64.b64encode(self.data).decode())
        finish = dict(kind='finish', request=key, binding=binding, result=result)
        self.direct(auth, dict(kind='worker', operation=finish), key)
        check(self.direct(auth, dict(kind='worker', operation=finish), key)['replay'], 'Lost result')
        changed = dict(finish, result=dict(result, evidence=dict(proof, packages=999)))
        self.direct(auth, dict(kind='worker', operation=changed), key, 'conflicting_result')
        self.act('owner', dict(kind='revoke', target=auth['assignment']))
        self.cli('down')
        self.cli('up')
        self.bound('producer', 'show', reason='revoked')
        self.act('owner', dict(kind='submit', question='inventory', worker=key, citation=proof['citation']))
        result = self.bound('owner', 'step', '--parent', self.view('owner')['head'], '--request-id', request(),
                            '--input', file, '--question', 'other', *INPUT[2:], *GRANT)
        self.act('owner', dict(kind='submit', question='other', worker=result['receipt']['attempt']['request'],
                 citation=result['result']['citation']))
        self.act('owner', grant('close'), 'judge')
        final = self.view('judge')
        check(len(final['manager_replies']) == 2, 'Lost manager reply')
        self.act('judge', dict(kind='attest', digest=final['closing_digest']))
        check(self.act('owner', dict(kind='close'))['view']['status'] == 'completed', 'Blocked manager')
        print('PASS conflicting finish, retained measurement, manager replies and independent attestation')

    def exercise(self):
        self.setup()
        proof = self.race(self.hierarchy())
        self.multiple(proof)
        self.interruption()
        self.late(proof)
        release(self, self.folder, self.uid, 'r2', self.rev)
        self.bound('coordinator', 'show', reason='plan_not_current')
        self.bound('coordinator', 'audit', reason='plan_not_current')


if __name__ == '__main__':
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as directory:
        fixture = Managed(Path(directory).resolve(), Path(sys.argv[1]).resolve(strict=True))
        try:
            fixture.exercise()
        finally:
            fixture.cleanup()
