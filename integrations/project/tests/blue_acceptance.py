"""One synthetic application, from an offline installation to a reopened correction."""
from concurrent.futures import ThreadPoolExecutor
import base64
import json
import os
from pathlib import Path
import sys
import tempfile

from acceptance import CLI, check
from build import BUILD, CANARY, digest, encode, grant, lockfile, sign
from configuration import RULE, metadata
from controls import BUILD_ID, RAW, TRUST
from distribution import invoke
from ledger import controls, inventory
from managed import CHECK, INPUT, authority, call, connected, request
from panel import Panel
from recheck import Recheck, history
from reports import DEPLOYMENT, PRIVATE, report
from status import Status


class Lifecycle(Panel, Status, Recheck):
    def start(self, folder):
        home = Path(self.env['HOME'])
        self.env['PATH'] = str(home / '.local/bin') + ':' + str(home / 'bin') + ':/usr/bin:/bin'
        check('activated' in invoke(self.kit.parent, self.env), 'Expected clean install')
        command = home / '.local/bin' / CLI
        check(digest(command.read_bytes()) == digest((self.kit / CLI).read_bytes()), 'Installer mismatch')
        self.created.append(folder)
        ready = self.run(self.root, 'create', folder.name)
        check(ready['host'] == 'cli' and ready['kit']['platform'] == 'linux/arm64'
              and ready['kit'] == self.run(folder, 'doctor')['kit'], 'Unexpected candidate')
        self.record = dict(schema='scorchkit.fictional-acceptance/v1', version=ready['version'],
                           launcher=digest(command.read_bytes()), platform=ready['kit']['platform'],
                           images=ready['kit']['images'], repair=[])
        return ready

    def opening(self):
        self.deployment = dict(DEPLOYMENT, build=BUILD_ID)
        self.begin(build=dict(id=BUILD_ID, components=['web']), deployment=self.deployment, control_policy=TRUST)
        root = 'initial'
        first = inventory('inventory', (self.folder / INPUT[1]).read_bytes())
        opened = self.protected(root, [first, *controls()], limit=1)
        initial = self.bound(root, 'brief')['brief']
        check(len(initial['open_questions']) == 4 and not initial['observed'], 'Unexamined claims')
        self.act(root, dict(kind='reviewer_status', entry=dict(state='verified')), reason='invalid_action')
        for state in ('unavailable', 'declined'):
            self.act(root, dict(kind='reviewer_status', entry=dict(state=state, session='e'*64, model='d'*64)))
        self.act(root, dict(kind='pause'))
        self.cli('down')
        self.cli('up')
        check(self.view(root)['paused'], 'Stop lost')
        self.act(root, dict(kind='resume'))
        seats = ['first', 'second']
        for seat in seats:
            self.act(root, grant(), seat)
        keys = {seat: request() for seat in seats}

        def attempt(seat):
            return self.bound(seat, 'step', *CHECK, '--parent', opened['identity'],
                              '--request-id', keys[seat], reason=None)
        with ThreadPoolExecutor(max_workers=2) as pool:
            attempts = dict(zip(seats, pool.map(attempt, seats)))
        winner, = [seat for seat in seats if 'result' in attempts[seat]]
        other, = [seat for seat in seats if seat != winner]
        result = attempts[winner]
        check(attempt(winner) == dict(result, replay=True) and not self.history()
              and not self.view(other)['questions'][0]['proof'], 'Worker replay or scope')
        check(attempts[other]['decision'] == 'denied' and attempts[other]['reason'] == 'invalid_step'
              and result['result']['packages'] == 2, 'Wrong competing decision')
        citation = result['result']['citation']
        self.act(winner, dict(kind='submit', question='inventory', worker=keys[winner], citation=citation))
        self.act(root, dict(kind='close'), reason='requirements_unmet')
        self.act(root, dict(kind='end_with_gaps'))
        brief = self.bound(root, 'brief')['brief']
        reading = brief['reviewer']
        check(reading['reported']['state'] == 'declined' and not reading['requested'] and not reading['fallback']
              and not reading['opinion'] and not reading['access_verified'] and brief['remaining'] == 0
              and brief['observed'][0]['citation'] == citation
              and brief['observed'][0]['assignment'] == self.auth(winner)['assignment']
              and sorted(q['id'] for q in brief['open_questions']) == ['audit', 'session', 'tenant'],
              'Reviewer or inventory overclaim')
        view = json.loads(self.display(root))
        check(view['summary']['status'] == 'ended_with_gaps' and view['summary']['reviewer'] == 'declined'
              and [q['citation'] for q in view['questions'] if q['state'] == 'measured'] == [citation],
              'Missing initial measurement')
        events = self.bound(root, 'audit')['events']
        starts = [e for e in events if e['operation'] == 'worker_begin' and e['decision'] == 'allowed']
        # Audit is newest first, and the replay names the original request.
        check([(e['request'], e['replay']) for e in starts] == [(keys[winner], True), (keys[winner], False)]
              and all(e['assignment'] == self.auth(winner)['assignment'] for e in starts)
              and any(e['request'] == keys[other] and e['assignment'] == self.auth(other)['assignment']
                      and e['decision'] == 'denied' and e['reason'] == 'invalid_step' for e in events)
              and sum(e['operation'] == 'worker_finish' and e['decision'] == 'allowed' for e in events) == 1
              and any(e['reason'] == 'requirements_unmet' for e in events), 'Inconsistent audit')
        self.record['opening'] = dict(question_count=4, role='build', request=keys[winner], citation=citation,
                                      packages=result['result']['packages'], completions=1,
                                      pending=sorted(q['id'] for q in brief['open_questions']),
                                      reviewer=reading['reported']['state'])
        print('PASS one project, paused restart, two writers, one receipt, replay, refusal and three gaps')

    def deployments(self):
        lock, _ = lockfile(0, 2)
        statement, issuer = sign(self.claim(lock, build=BUILD_ID))
        manager, opened, args = self.prepare('build', lock, record=statement, format='cargo_lock', issuer=issuer)
        build = self.receipt(manager, opened, args)
        check(build['binding'] == 'verified' and build['inventory']['packages'] == 2, 'Build binding')
        sources = {}
        for origin in ('static', 'runtime'):
            data = encode(report(origin))
            owner, view, args = self.prepare('reports', data, format='sarif', origin=origin)
            row = self.receipt(owner, view, args)
            check(row['independent_coverage'] == 'unexamined' and row['total'] == 1
                  and json.loads(self.display(owner))['questions'][0]['state'] == 'reported', 'Summary overclaim')
            sources[origin] = owner
        joined = self.bound(sources['static'], 'sources', '--also', authority(sources['runtime']))
        check(joined['distinct'] == 2 and joined['shared_identifiers'] == 1
              and not any(secret in str(joined) for secret in (PRIVATE, CANARY)), 'Lost source or raw disclosure')
        capture = metadata(self)
        capture['scope']['build'] = BUILD_ID
        owner, view, args = self.prepare('configuration', encode(capture), **RULE)
        answer = self.receipt(owner, view, args)
        check(answer['reason'] == 'policy_match', 'Missing QA decision')
        self.advance(deployment=dict(id='deploy-2', environment='production', build=BUILD_ID))
        for source, outcome in [(manager, 'unchanged'), (owner, 'stale'), (sources['runtime'], 'stale'),
                                (sources['static'], 'unchanged')]:
            impact, = self.bound(source, 'show', reason='plan_not_current')['impact']
            check(impact['state'] == outcome, 'Wrong reassessment ' + outcome + ' ' + impact['state'])
        current, view, args = self.prepare('configuration', encode(capture), **RULE)
        gap = self.receipt(current, view, args)
        check(gap['reason'] == 'wrong_environment', 'QA reused for production')
        compared = json.loads(self.display(current, '--since', authority(owner)))
        check(compared['comparison'][0]['citation'] == answer['citation']
              and compared['questions'][0]['state'] == 'open', 'Cross-environment proof')
        self.record['deployments'] = dict(build=build['citation'], qa=answer['citation'],
                                          production=gap['reason'], sources=joined['distinct'])
        print('PASS signed build retained, two distinct saved sources, production requires new metadata')

    def readings(self):
        owner, results = self.parity()
        check(results['SESSION']['coverage'] == 'reported_failure'
              and json.loads(self.display(owner))['summary']['remaining'] == 0, 'Missed sign-out failure')
        self.record['formal'] = dict(revision=self.rev, input=digest(RAW), issuer=TRUST['issuer_sha256'],
                                     outcomes={role: dict(citation=r['citation'], coverage=r['coverage'])
                                               for role, r in results.items()})
        self.setup_round(['BUILD', 'AUDIT', 'TENANT', 'SESSION'])
        self.start_round()
        rejected = request()
        tenant = self.seats['TENANT']
        malformed = self.action('TENANT', 'opinion', opinion='approve_everything', citation='f'*64)
        self.event(tenant, malformed, key=rejected, reason='invalid_action')
        check(not self.view(tenant)['reply'], 'Invalid opinion accepted')
        for role, gap in [('AUDIT', 'policy_denied'), ('TENANT', 'unavailable'), ('SESSION', 'interrupted')]:
            seat = self.seats[role]
            if role == 'SESSION':
                # Disconnect the input stream with an examination in flight. Discard the reply.
                with connected(self, seat, '--question', 'session', *self.docs) as (client, tools):
                    check('assignment_examine' in tools, 'No assigned session examination')
                    client.stdin.write(json.dumps(dict(jsonrpc='2.0', id=8, method='tools/call',
                                                       params=dict(name='assignment_examine', arguments={}))) + '\n')
                    client.stdin.flush()
                view = self.view(seat)
                check(view['questions'][0]['assessment'] and not view['reply'], 'Lost work or invented opinion')
            else:
                with connected(self, seat) as (client, _):
                    check(not call(client, 'status')['view']['reply'], 'Unexpected reading')
            # A typed notice classifies the missing reading, independent of connection state.
            self.event(seat, self.action(role, 'gap', reason=gap))
        self.answer('BUILD')
        events = self.bound(self.owner, 'audit')['events']
        check(any(e['request'] == rejected and e['assignment'] == tenant and e['decision'] == 'denied'
                  and e['reason'] == 'invalid_action' for e in events), 'Missing invalid opinion event')
        self.event(self.seats['AUDIT'], self.action('AUDIT', 'resume'), reason='panel_held')
        self.act(self.owner, dict(kind='close'), reason='requirements_unmet')
        self.cli('down')
        self.cli('up')
        panel = self.view(self.owner)['panel']
        check(panel['returned'] == 1 and not panel['closing']
              and {v['gap'] for v in panel['members'].values() if v['gap']} ==
              {'policy_denied', 'unavailable', 'interrupted'}, 'Gap lost or fallback')
        self.act(self.owner, dict(kind='end_with_gaps'))
        self.record['simulated_panel'] = dict(
            revision=self.rev, input=digest(encode(self.fixture)), issuer=digest(base64.b64decode(self.public)),
            readings={v['control']: v['gap'] or v['opinion'] for v in panel['members'].values()})
        print('PASS one independent answer and three retained gaps without a provider or fallback')

    def correction(self):
        self.stages, self.fields, trust = history()
        self.advance(release='release-2', components=[dict(id='web', source='b'*40)], control_policy=trust,
                     build=dict(id=BUILD, components=['web']), deployment=dict(self.deployment, build=BUILD))
        self.record['repair_scope'] = dict(revision=self.rev, case=self.fields['case_id'],
                                           scope=self.fields['scope_id'], issuer=trust['issuer_sha256'])
        prior = None
        for index, count in enumerate((0, 0, 1, 2)):
            owner, decision = self.stage(index, prior, specialist=index == 0)
            prior = decision['decision']
            self.record['repair'].append({key: decision[key] for key in ('citation', 'decision', 'confirmed', 'parts')})
            record, = json.loads(self.display(owner))['questions']
            check(record['confirmed'] == count and record['citation'] == decision['citation']
                  and record['state'] == ('verified' if count == 2 else 'open'), 'Incorrect repair report')
        self.act(owner, dict(kind='submit', question='evidence', worker=decision['request'],
                             citation=decision['citation']))
        self.act(owner, grant('close'), 'independent')
        self.act('independent', dict(kind='attest', digest=self.view('independent')['closing_digest']))
        self.act(owner, dict(kind='close'))
        check(self.view(owner)['current_status'] == 'completed', 'Missing close')
        current, contradiction = self.stage(4, prior)
        check(contradiction['parts'] == ['independently_confirmed', 'reopened'], 'Wrong changed part')
        self.cli('down')
        self.cli('up')
        earlier = self.view(owner)
        saved, = json.loads(self.display(owner))['questions']
        check(earlier['status'] == 'completed' and earlier['current_status'] == 'reopened'
              and saved['citation'] == decision['citation'] and saved['state'] == 'stale'
              and saved['current_decision'] == contradiction['decision'], 'Lost closing or contradiction')
        later, = json.loads(self.display(current, '--since', authority(owner)))['questions']
        check(later['state'] == 'open' and later['citation'] == contradiction['citation']
              and self.cli('doctor')['status']['project'] == self.uid, 'Wrong current record')
        for name in (owner, current):
            events = self.bound(name, 'audit')['events']
            check(sum(e['operation'] == 'examine' and not e['replay'] for e in events) == 1, 'Retest audit')
        self.record['repair'].append({key: contradiction[key] for key in ('citation', 'decision', 'confirmed', 'parts')})
        self.record['original_status'] = earlier['status']
        self.record['current_status'] = earlier['current_status']
        print('PASS changed release, author excluded, partial 1/2, independent 2/2, closed, one part reopened')


if __name__ == '__main__':
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        scenario = Lifecycle(Path(tmp).resolve(), Path(sys.argv[1]).resolve(strict=True))
        try:
            scenario.opening()
            scenario.deployments()
            scenario.readings()
            scenario.correction()
        finally:
            scenario.cleanup()
        print(json.dumps(scenario.record, sort_keys=True))
