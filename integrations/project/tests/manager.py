"""Fresh native Codex projects, operator grants and deterministic no-account resumption."""
import json
import os
from pathlib import Path
import sys
import tempfile

from capabilities import check, invoke, release
from ledger import inventory
from managed import CHECK, INPUT, Managed, authority, call, connected, grant, request, verify
from managed_hosts import codex

OWNER = ['--authority', authority('manager')]
CONFIG = ['managed', 'config', *OWNER, '--host', 'codex', '--install', *CHECK]

# Fail only the first managed start, between private file creation and the service transaction.
INTERRUPT = '''#!/usr/bin/python3 -I
import json, os, subprocess, sys
real = os.path.expanduser('~/bin/docker')
args = sys.argv[1:]
if args[0] == 'exec' and args[-1] == 'request':
    data = sys.stdin.buffer.read()
    if json.loads(data).get('operation', {}).get('kind') == 'start':
        sys.exit(1)
    sys.exit(subprocess.run([real, *args], input=data).returncode)
os.execv(real, [real, *args])
'''


class Manager(Managed):
    def brief(self, *args):
        return self.cli('managed', 'brief', *OWNER, *args)['brief']

    def initial(self):
        self.folder = self.root / 'Fictional'
        self.uid = self.start(self.folder)['project']
        (Path(self.env['HOME']) / 'bin/omp').unlink()
        preview = self.cli('managed', 'example')
        check(preview['state'] == 'preview' and not (self.folder / authority('manager')).exists(), 'Implicit opt in')
        self.cli('managed', 'example', '--approval', request(), fail=True)
        tools = self.root / 'fault'
        tools.mkdir()
        shim = tools / 'docker'
        shim.write_text(INTERRUPT)
        shim.chmod(0o700)
        original = self.env['PATH']
        try:
            self.env['PATH'] = str(tools) + ':' + original
            self.cli('managed', 'example', '--approval', preview['approval'], fail=True)
        finally:
            self.env['PATH'] = original
        reserved = self.auth('manager')
        view = self.cli('managed', 'example', '--approval', preview['approval'])['view']
        check(view['assignment'] == reserved['assignment'], 'Did not reconcile private reservation')
        self.rev = preview['identity']
        check(view['revision'] == self.rev and view['remaining'] == 1, 'Bad opening')
        self.cli('managed', 'example', '--approval', preview['approval'], fail=True)
        original = self.brief()
        check(original['footprint']['release'] == 'fictional-1' and original['project'] == self.uid
              and not original['observed'] and not original['check']['eligible']
              and len(original['open_questions']) == 4, 'Invalid initial summary')
        with connected(self, 'manager') as (client, names):
            check('assignment_check' not in names and 'error' in invoke(client, 'assignment_check'),
                  'Published without grant')
            check(call(client, 'brief')['brief'] == original, 'Divergent direct brief')
            verify(call(client, 'close'), 'requirements_unmet')
        return view

    def native(self):
        view = self.initial()
        spec = self.cli(*CONFIG)
        path = self.folder / '.codex/config.toml'
        check(self.cli(*CONFIG) == spec and spec['registration'] == 'project_file_only' and
              self.auth('manager')['key'] not in path.read_text() and path.stat().st_mode & 0o077 == 0,
              'Installation identity or privacy')
        self.cli('managed', 'config', *OWNER, '--host', 'codex', '--install', fail=True)
        ignore = path.parent / '.gitignore'
        ignore.write_text('other\n')
        self.cli(*CONFIG, fail=True)
        check(ignore.read_text() == 'other\n', 'Replaced an edited ignore rule')
        ignore.write_text('/config.toml\n')
        self.cli(*CONFIG)
        sample = self.folder / INPUT[1]
        original = sample.read_bytes()
        with connected(self, 'manager', *CHECK) as (client, names):
            sample.write_bytes(original + b' ')
            check_row = call(client, 'brief')['brief']['check']
            check(not check_row['eligible'] and check_row['installed'] and check_row['granted']
                  and check_row['session_gap'] == 'input_changed', 'Incorrect availability')
            sample.write_bytes(original)
        expected = self.brief(*CHECK)
        check(expected['check']['eligible'] and expected['next']['action'] == 'inventory_scan', 'No work')
        tools = ['assignment_brief', 'assignment_close', 'assignment_check', 'assignment_submit',
                 'assignment_brief', 'assignment_close']
        before, early, run, answer, after, late = codex(self, spec, tools)
        check(before['brief'] == expected and before['client'] == dict(adapter='codex', connected=True,
              pin='launcher_verified', daybreak_blue='unverified', provider_request=False), 'Client identity')
        verify(early, 'requirements_unmet')
        verify(late, 'requirements_unmet')
        check(run['brief']['next']['action'] == 'submit_receipt' and answer['decision'] == 'allowed',
              'No inventory deliverable')
        brief = after['brief']
        proof, = brief['observed']
        check(proof['receipt'] == run['receipt']['attempt']['request'] and proof['packages'] == 2
              and proof['citation'] == run['result']['citation'] and proof['assignment'] == view['assignment']
              and brief['remaining'] == 0 and brief['stop'] == 'attempt_limit'
              and {q['id'] for q in brief['open_questions']} == {'tenant', 'session', 'audit'}
              and brief['next'] == dict(owner='operator', action='supply_missing_evidence'),
              'Brief not backed by receipt')
        self.cli('down')
        self.cli('up')
        check(self.brief(*CHECK) == brief, 'CLI and Codex diverged after restart')
        with connected(self, 'manager', *CHECK) as (client, names):
            check('assignment_check' not in names and call(client, 'brief')['brief'] == brief,
                  'Retry was eligible')
            check(call(client, 'close') == late, 'Bypassed manager rule')
        self.act('manager', grant('close'), 'closer')
        self.bound('closer', 'brief', '--input', '/', reason='manager_required')
        print('PASS native project, no OMP, no provider, one check, cited local reply and withheld closure')
        return brief

    def statuses(self):
        before = self.brief()
        check(before['reviewer']['reported']['state'] == 'unconfigured', 'Inferred access')
        for bad in (dict(state='verified'), dict(state='unavailable', session='private-canary'),
                    dict(state='declined', model='a' * 64, session='b' * 64, opinion='private-canary')):
            self.act('manager', dict(kind='reviewer_status', entry=bad), reason='invalid_action'
                     if 'opinion' in bad or bad['state'] == 'verified' else 'invalid_review_status')
        for state in ['unconfigured', 'unavailable', 'declined']:
            entry = dict(state=state)
            if state != 'unconfigured':
                entry.update(session='c' * 64, model='d' * 64)
            self.act('manager', dict(kind='reviewer_status', entry=entry))
            result = self.brief()
            row = result['reviewer']
            check(row['reported']['state'] == state and not row['access_verified'] and row['opinion'] is None
                  and not row['requested'] and not row['fallback'] and result['observed'] == before['observed']
                  and 'private-canary' not in json.dumps(result), 'Promoted provider state')
        self.act('manager', dict(kind='reviewer_status', entry=dict(state='unconfigured')),
                 reason='reviewer_declined')
        self.cli('down')
        self.cli('up')
        check(self.brief() == result, 'Provider status lost')
        events = self.bound('manager', 'audit')['events']
        check(sum(e['operation'] == 'worker_begin' and e['decision'] == 'allowed' for e in events) == 1
              and any(e['operation'] == 'brief' for e in events) and 'private-canary' not in json.dumps(events),
              'Manager audit mismatch')
        release(self, self.folder, self.uid, 'second', self.rev)
        self.bound('manager', 'brief', reason='plan_not_current')
        print('PASS distinct negative reviewer states, no positive claim, refusal preserved and stale brief denied')

    def handoff(self):
        source = inventory('inventory', (self.folder / INPUT[1]).read_bytes())
        view = self.protected('lead', questions=[source], limit=1)
        self.act('lead', grant(seconds=1), 'short')
        import time
        time.sleep(1.1)
        check(self.bound('lead', 'brief')['brief']['next']['action'] == 'reconcile_assignment',
              'Assigned to expired actor')
        self.act('lead', dict(kind='revoke', target=self.auth('short')['assignment']))
        result = self.bound('lead', 'step', '--parent', view['identity'], '--request-id', request(), *CHECK)
        with connected(self, 'lead') as (client, names):
            handoff = call(client, 'brief')['brief']['next']
            check('assignment_submit' not in names and handoff ==
                  dict(owner='operator', action='select_question', question='inventory'), 'No selected question')
        self.act('lead', dict(kind='submit', question='inventory', worker=result['receipt']['attempt']['request'],
                              citation=result['result']['citation']))
        check(self.bound('lead', 'brief')['brief']['next']['action'] == 'delegate_close', 'No closer yet')
        self.act('lead', grant('close'), 'final')
        check(self.bound('lead', 'brief')['brief']['next']['action'] == 'independent_review', 'Missed closer')
        print('PASS expired recipient, reselect question, delegate close and active closer')


if __name__ == '__main__':
    os.umask(0o077)
    results = []
    for i in range(2):
        with tempfile.TemporaryDirectory() as directory:
            instance = Manager(Path(directory).resolve(), Path(sys.argv[1]).resolve(strict=True))
            try:
                results.append(instance.native())
                if i == 0:
                    instance.handoff()
                    instance.statuses()
            finally:
                instance.cleanup()
    a, b = results
    check(a['project'] != b['project'] and a['revision'] != b['revision'] and a['review'] != b['review'] and
          a['observed'][0]['citation'] == b['observed'][0]['citation'] and
          a['observed'][0]['receipt'] != b['observed'][0]['receipt'], 'Cross-project history')
    print('PASS two isolated homes and projects, matching content and distinct receipt owners')
