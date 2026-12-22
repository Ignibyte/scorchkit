"""Fictional scoped repair histories through the installed CLI, MCP and offline verifier."""
import base64
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from build import BUILD, SIGN, lockfile, sign, call, check, connected, digest, encode, grant, request
from configuration import Configuration, DEPLOYMENT, RULE, metadata
from controls import BUILD_ID, FIXTURES, KEY, RAW, ROOT, TRUST, offline, question

PARTS = ['client_state', 'server_state']


def history():
    reader = Path(os.environ.get('CARGO_TARGET_DIR', ROOT / 'target')) / 'debug/scorchkit'
    original = subprocess.check_output([reader, 'review-findings', '--fixture', '--repository',
                                        'sample/checkout', '--revision', 'a' * 40],
                                       input=(ROOT / 'tests/fixtures/reviews/daybreak.json').read_bytes(), timeout=20)
    doc = json.loads((FIXTURES / 'remediation.json').read_bytes())
    doc['controls'][3]['exclude'] = 'no_release'
    saved = doc['remediation']
    first = saved['decisions'][0]['claim']
    case = first['case_id']
    saved['decisions'] = []
    pin = offline(doc)['plan_id']
    saved['repairs'] = [dict(case_id=case, change=first['change'], revision=first['revision'],
                            author_sha256=first['author_sha256'], original_report_sha256=digest(original),
                            fixed_at='2026-12-10T10:00:00Z', parts=PARTS)]
    baseline = json.loads(subprocess.check_output([reader, 'review-controls', '--fixture', '--expect-plan', pin],
                                                  input=encode(doc), timeout=20))['remediation']
    scope = baseline['repairs'][case]['scope_id']
    head = baseline['head']
    hashes = []
    for i, part in enumerate([0, 0, 1, 1, 1, 1]):
        claim = dict(first, plan_id=pin, parent=head, reviewer_sha256='e'*64 if i else first['author_sha256'],
                     result='failed' if i in (3, 5) else 'passed',
                     evidence_sha256=digest(bytes([i if i != 5 else 1])),
                     retest=dict(scope_id=scope, part=PARTS[part], checked_at='2026-12-11T08:00:00Z'))
        head = digest(encode(['scorchkit.fix-review/v1', claim]))
        saved['decisions'].append(dict(claim=claim))
        hashes.append(head)
    signing = SIGN.split('console.log')[0] + """
const signatures = JSON.parse(msg).map(m=>sign(null,Buffer.from(m),privateKey).toString('base64'));
console.log(JSON.stringify({key:key.toString('base64'),signatures}));
"""
    result = json.loads(subprocess.check_output(['node', '-e', signing], input=encode(hashes), timeout=10))
    for row, signature in zip(saved['decisions'], result['signatures']):
        row.update(signature=signature)
    public = result['key'].encode()
    policy = dict(TRUST, plan_id=pin, issuer_sha256=digest(base64.b64decode(public)))
    stages = [encode(dict(doc, remediation=dict(saved, decisions=saved['decisions'][:i]))) for i in range(7)]
    return stages, dict(record=public, case_id=case, scope_id=scope, parts=PARTS), policy


class Recheck(Configuration):
    def launch(self):
        self.stages, self.fields, policy = history()
        self.begin(components=[dict(id='web', source='b'*40)], deployment=DEPLOYMENT, control_policy=policy)

    def stage(self, i, prior=None, specialist=False):
        reason = 'recorded_change' if not prior else 'contradiction' if i == 4 else 'follow_up'
        owner, view, args = self.prepare('recheck', self.stages[i], previous=prior, rationale=reason, **self.fields)
        if specialist:
            self.act(owner, grant('build', question='evidence'), 'wrong', reason='role_not_permitted')
            self.act(owner, grant('evidence', question='evidence'), 'specialist')
            with connected(self, 'specialist', *args) as (client, names):
                check('assignment_examine' in names, 'Retest unavailable')
                answer = call(client, 'examine')
                check(call(client, 'examine')['replay'], 'Duplicate decision')
        else:
            answer = self.examine(owner, view, args)
        q, = answer['view']['questions']
        a = q['assessment']
        check(a['status'] == ('established' if i == 3 else 'open') and a.get('decision')
              and a['previous'] == prior and a['rationale'] == reason and bool(q['proof']) == (i == 3),
              'Unexpected repair ' + str(a))
        return owner, a

    def exception(self, owner, report):
        until = int(time.time()) + 6
        entry = dict(question='evidence', citation=report['citation'], owner='d'*64,
                     reason='scheduled_retest', expires_at=until)
        ack = dict(kind='exception', entry=entry)
        self.act('specialist', ack, reason='manager_required')
        self.act(owner, dict(ack, entry=dict(entry, expires_at=until + 31*86400)), reason='invalid_exception')
        key = request()
        first = self.act(owner, ack, key=key)['view']
        check(first['exceptions'][0]['state'] == 'active' and not first['questions'][0]['proof']
              and self.act(owner, ack, key=key)['replay'], 'Exception altered proof or lost retry')
        self.act(owner, dict(kind='close'), reason='requirements_unmet')
        self.cli('down')
        self.cli('up')
        time.sleep(max(0, until + 1 - time.time()))
        current = self.bound(owner, 'brief')['brief']
        check(current['exceptions'][0]['state'] == 'expired' and current['open_questions']
              and current['next']['action'] == 'review_expired_exception', 'Missed expiry')
        self.act(owner, dict(ack, entry=dict(entry, expires_at=until + 900)), reason='already_acknowledged')
        print('PASS operator-only bounded exception, restart, expiry and no extension or proof')

    def exercise(self):
        owner, start = self.stage(0, specialist=True)
        check(start['parts'] == ['unexamined'] * 2, 'Premature evidence')
        self.exception(owner, start)
        _, same = self.stage(1, start['decision'])
        check(same['confirmed'] == 0, 'Author confirmed own change')
        _, partial = self.stage(2, same['decision'])
        check(partial['reason'] == 'partially_confirmed' and partial['parts'][1] == 'unexamined', 'Lost open part')
        manager, verified = self.stage(3, partial['decision'])
        check(verified['confirmed'] == 2, 'Independent checks rejected')
        self.act(manager, dict(kind='submit', question='evidence', worker=verified['request'], citation=verified['citation']))
        self.act(manager, grant('close'), 'closer')
        self.act('closer', dict(kind='attest', digest=self.view('closer')['closing_digest']))
        self.act(manager, dict(kind='close'))
        for stage, previous, reason in [(3, verified['decision'], 'no_new_evidence'),
                                        (4, partial['decision'], 'prior_required'),
                                        (6, verified['decision'], 'reused_evidence')]:
            rejected = self.one('recheck', self.stages[stage] + b' ', previous=previous, rationale='contradiction',
                                **self.fields)
            check(rejected['reason'] == reason and 'decision' not in rejected, 'Recycled result ' + str(rejected))
        check(self.view(manager)['current_status'] == 'completed', 'Rejected attempt changed decision')
        current, contradiction = self.stage(4, verified['decision'])
        check(contradiction['reason'] == 'reopened' and contradiction['parts'] == ['independently_confirmed', 'reopened'],
              'Unrelated part reopened')
        old = self.view(manager)
        q, = old['questions']
        check(old['status'] == 'completed' and old['current_status'] == 'reopened'
              and q['assessment'] == verified and not q['proof']
              and q['reassessment']['decision'] == contradiction['decision'], 'Lost old or new decision')
        self.act(owner, dict(kind='close'), reason='review_superseded')
        print('PASS same author, partial, independent closure, replay denials, one-part reopening and retained history')
        return current, contradiction

    def impact(self, current, contradiction):
        owner, view, args = self.prepare('configuration', encode(metadata(self)), **RULE)
        capture = self.examine(owner, view, args)['view']['questions'][0]['assessment']

        def compare(name, report, state, dependency):
            row, = self.bound(name, 'show', reason='plan_not_current')['impact']
            check(row['state'] == state and row['dependency'] == dependency
                  and row['citation'] == report['citation'], 'Incorrect release impact ' + str(row))

        lock, _ = lockfile(0, 2)
        record, issuer = sign(dict(self.claim(lock), source='b' * 40))
        build, base, args = self.prepare('build', lock, format='cargo_lock', issuer=issuer, record=record)
        binding = self.examine(build, base, args)['view']['questions'][0]['assessment']
        check(binding['binding'] == 'verified', 'Binding needed for label change')
        self.advance(release='release-2')
        compare(build, binding, 'stale', 'release')
        compare(current, contradiction, 'unchanged', 'none')
        self.advance(deployment=dict(DEPLOYMENT, id='deploy-2'))
        compare(owner, capture, 'stale', 'deployment')
        compare(current, contradiction, 'unchanged', 'none')
        self.advance(build=dict(id='c'*64, components=['web']), deployment=dict(self.deployment, build='c'*64))
        compare(owner, capture, 'stale', 'build')
        compare(current, contradiction, 'unchanged', 'none')
        self.advance(build=None, deployment=dict(id='deploy-2', environment='qa'))
        compare(owner, capture, 'unknown', 'build')
        compare(current, contradiction, 'unchanged', 'none')
        previous = self.bound(current, 'show', reason='plan_not_current')
        check(not previous['stale'], 'Unchanged claim also marked stale')
        prior = previous['impact'][0]['retest']
        later, attempt = self.stage(5, prior['decision'])
        governing = self.view(later)['questions'][0]['current_retest']
        check(attempt['reason'] == 'reopened' and attempt['last_evidence'] != contradiction['last_evidence']
              and governing['part_evidence'] == prior['part_evidence']
              and governing['part_evidence'][1] == contradiction['last_evidence'], 'Later pass hid a failure')
        print('PASS release, deployment, build and missing links, prior decision recovery and governing receipt')

    def inventory_change(self):
        self.advance(control_policy=TRUST, components=[dict(id='web', source='a'*40)],
                     build=dict(id=BUILD_ID, components=['web']), deployment=dict(DEPLOYMENT, build=BUILD_ID))
        owner = 'formal'
        view = self.protected(owner, [question(c) for c in ('BUILD', 'TENANT')], limit=2)
        records = self.folder / '.local/formal-input.json'
        public = self.folder / '.local/issuer.pub'
        records.write_bytes(RAW)
        public.write_bytes(KEY)
        for name in ('build', 'tenant'):
            result = self.examine(owner, view, ['--question', name, '--allow', 'controls',
                                               '--input', records, '--record', public])['view']
            view = dict(identity=result['head'])
        check(all(q['proof'] for q in result['questions']), 'Missing formal proof')
        row = self.cli('observe', '--format', 'cyclone_dx', 'modules/custom/example-report/fixtures/inventory.json')['latest']
        self.advance(inventory=dict(position=1, citation=row['citation'], sha256=row['sha256'], build=BUILD_ID))
        build, tenant = self.bound(owner, 'show', reason='plan_not_current')['impact']
        check(build['state'] == 'stale' and build['dependency'] == 'inventory'
              and tenant['state'] == 'unchanged', 'Missed inventory change')
        print('PASS inventory-only change affects formal BUILD independently of TENANT')


if __name__ == '__main__':
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        p = Recheck(Path(tmp).resolve(), Path(sys.argv[1]).resolve(strict=True))
        try:
            p.launch()
            p.impact(*p.exercise())
            p.inventory_change()
        finally:
            p.cleanup()
