"""Fictional operator-declared sessions. Real local assignments and checks, simulated opinions."""
import base64
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import uuid

from build import CANARY, SIGN, call, check, connected, digest, encode, grant, request, verify
from capabilities import invoke
from configuration import RULE, metadata
from controls import CASES, Controls, EXPECTED, TRUST, offline
from managed import authority


def session():
    return digest(uuid.uuid4().bytes)


def signed_round(roles, mixed=False):
    # One ephemeral issuer for all synthetic claims. The caller receives only the public key.
    fixture = dict(CASES, controls=[dict(id=c) for c in roles], checks=[])
    if mixed:
        fixture['controls'].append(dict(id='TENANT', exclude='single_tenant'))
    pin = offline(fixture)['plan_id']
    for check_row in copy.deepcopy(CASES['checks']):
        claim = check_row['claim']
        if claim['control'] not in roles:
            continue
        claim['plan_id'] = pin
        for case in claim['cases']:
            case['result'] = 'passed'
        if claim['control'] != 'BUILD':
            claim['evidence'] = '1' * 64
        fixture['checks'].append(dict(claim=claim))
    if mixed:
        second = dict(fixture['checks'][0]['claim'], evidence='2'*64)
        fixture['checks'].append(dict(claim=second))
    messages = [digest(encode(['scorchkit.control-check/v1', row['claim']])) for row in fixture['checks']]
    signing = SIGN.split('console.log')[0] + """
const signatures = JSON.parse(msg).map(m=>sign(null,Buffer.from(m),privateKey).toString('base64'));
console.log(JSON.stringify({key:key.toString('base64'),signatures}));
"""
    result = json.loads(subprocess.check_output(['node', '-e', signing], input=encode(messages), timeout=10))
    for row, signature in zip(fixture['checks'], result['signatures']):
        row['signature'] = signature
    public = result['key'].encode()
    policy = dict(TRUST, plan_id=pin, issuer_sha256=digest(base64.b64decode(public)))
    return fixture, public, policy


class Panel(Controls):
    def event(self, who, event, key=None, reason='accepted'):
        path = self.folder / '.local/event.json'
        path.write_bytes(encode(event))
        return self.bound(who, 'panel', path, '--request-id', key or request(), *self.docs, reason=reason)

    def setup_round(self, roles, extra=False, nested=False, mixed=False):
        self.fixture, public, trust = signed_round(roles, mixed)
        self.public = public
        self.advance(control_policy=trust)
        self.owner = 'root-' + request()
        raw = encode(self.fixture)
        self.docs = self.selection('BUILD', raw, public)[2:]
        items = [dict(id=role.lower(), criterion=dict(kind='controls', control=role,
                                                     sha256=digest(raw), record=digest(public))) for role in (list(roles)+['TENANT'] if mixed else roles)]
        if extra:
            headers = metadata(self)
            headers['scope']['build'] = self.deployment['build']
            capture = encode(headers)
            self.capture = self.folder / '.local/qa.json'
            self.capture.write_bytes(capture)
            items.append(dict(id='config', criterion=dict(kind='configuration', sha256=digest(capture), **RULE)))
        self.protected(self.owner, items, limit=len(items))
        self.opening = dict(kind='open', round_id=str(uuid.uuid4()), manager_session=session(), members=[])
        briefs = []
        for row in self.fixture['checks']:
            control, evidence = row['claim']['control'], row['claim']['evidence']
            if any(b['control'] == control for b in briefs):
                continue
            briefs.append(dict(control=control, evidence=evidence))
            self.opening['members'].append(dict(question=control.lower(), evidence=evidence,
                                                session=session(), delegate=nested and control == 'BUILD'))
        self.base = dict(round_id=self.opening['round_id'], briefs=briefs)
        self.original = offline(dict(self.fixture, panel=self.base), self.public)['panel']['assignments']

    def start_round(self):
        key = request()
        opened = self.event(self.owner, self.opening, key)
        check(self.event(self.owner, self.opening, key)['replay'], 'Repeated issuance')
        panel = opened['view']['panel']
        self.seats = {m['control']: seat for seat, m in panel['members'].items()}
        check(set(self.seats) == set(self.original) and panel['returned'] == 0 and not panel['closing'],
              'Wrong roster')
        for seat, item in panel['members'].items():
            official = self.original[item['control']]
            check(official['id'] == item['assignment'] and official['skill_sha256'] == item['skill_sha256']
                  and self.auth(seat)['assignment'] == seat, 'Offline assignment mismatch')
            path = self.folder / '.agents/skills' / item['skill'] / 'SKILL.md'
            check(digest(path.read_bytes()) == item['skill_sha256'], 'Different installed role skill')
        self.act(self.owner, grant('close'), 'early', reason='panel_appointment_required')
        self.event(self.owner, dict(kind='appoint', assignment='a'*64, session=session()),
                   reason='closing_prerequisites')

    def action(self, role, kind, **kwargs):
        return dict(kind=kind, assignment=self.original[role]['id'], **kwargs)

    def answer(self, role, opinion='support'):
        seat = self.seats[role]
        args = ['--question', role.lower(), *self.docs]
        with connected(self, seat, *args) as (client, names):
            check('assignment_examine' in names and 'assignment_support' in names and
                  not set(names).intersection({'assignment_submit', 'assignment_close', 'assignment_check'}),
                  'Role tool boundary')
            result = call(client, 'examine')
            row, = result['view']['questions']
            check(row['assessment']['verified'] and row['assessment']['assignment'] == seat, 'Missing check')
            check(invoke(client, 'assignment_support')['result']['isError'], 'Unseen opinion')
            view = call(client, 'status')['view']
            check(len(view['questions']) == 1 and 'members' not in view['panel'], 'Sibling details visible')
            reply = verify(call(client, opinion), 'accepted')
            check(reply['view']['reply']['citation'] == row['assessment']['citation'], 'Mismatched receipt')
        repeated = self.action(role, 'opinion', opinion='supports', citation=row['assessment']['citation'])
        self.event(seat, repeated, reason='already_submitted')

    def closer(self, accept=True):
        panel = self.view(self.owner)['panel']
        closing = panel['closing']
        step = dict(kind='appoint', assignment=closing['assignment'], session=panel['manager_session'])
        self.event(self.owner, step, reason='independent_close_required')
        step['session'] = next(iter(panel['members'].values()))['session']
        self.event(self.owner, step, reason='independent_close_required')
        appointed = self.event(self.owner, dict(step, session=session()))['view']['panel']['closing']
        self.close_id = appointed['seat']
        view = self.view(self.close_id)
        check(view['role'] == 'close' and not view['can_check'], 'Closer received a check')
        reply = dict(kind='closing', assignment=closing['assignment'], digest='a'*64, accept=accept)
        self.event(self.close_id, reply, reason='closing_prerequisites')
        self.event(self.close_id, dict(reply, digest=view['closing_digest']))

    def finish(self):
        with connected(self, self.close_id) as (client, names):
            check('assignment_attest' in names and 'assignment_examine' not in names, 'Closing operations')
            call(client, 'status')
            verify(call(client, 'attest'), 'accepted')
        result = self.act(self.owner, dict(kind='close'))
        check(result['view']['status'] == 'completed', 'Not closed')

    def build_only(self):
        self.setup_round(['BUILD'], nested=True)
        self.start_round()
        seat = self.seats['BUILD']
        self.act(seat, grant('build', question='build'), 'child')
        with connected(self, 'child', '--question', 'build', *self.docs) as (client, _):
            report = call(client, 'examine')['view']['questions'][0]['assessment']
            step = self.action('BUILD', 'opinion', opinion='supports', citation=report['citation'])
            self.event(seat, step, reason='child_reply_required')
            verify(call(client, 'submit'), 'accepted')
        self.event(seat, dict(step, assignment='a'*64), reason='stale_assignment')
        self.event(seat, dict(step, citation='b'*64), reason='observation_required')
        self.event(seat, step)
        self.closer()
        self.finish()
        print('PASS single BUILD round, nested receipt, missing reply, distinct CLOSE, stale replies and closure')

    def full(self):
        self.setup_round(EXPECTED, extra=True)
        self.event(self.owner, dict(self.opening, members=self.opening['members'][:-1]), reason='invalid_roster')
        invalid = copy.deepcopy(self.opening)
        invalid['members'][0]['session'] = invalid['members'][1]['session']
        self.event(self.owner, invalid, reason='invalid_participant')
        self.start_round()
        self.answer('AUDIT')
        participant = self.seats['SESSION']
        self.event(participant, self.action('TENANT', 'gap', reason='interrupted'), reason='stale_assignment')
        for reason in ('interrupted', 'timed_out'):
            self.event(participant, self.action('SESSION', 'gap', reason=reason))
            check(not self.view(participant)['can_check'], 'Held operation advertised')
            self.event(participant, self.action('SESSION', 'resume'))
        self.cli('down')
        self.cli('up')
        panel = self.view(self.owner)['panel']
        check(panel['returned'] == 1 and len(panel['members'][participant]['events']) == 4,
              'Interrupted history lost')
        for role in ('TENANT', 'SESSION', 'BUILD'):
            self.answer(role)
        self.closer()
        brief = self.bound(self.owner, 'brief')['brief']
        round_data = brief['panel']
        check(round_data['closing']['accepted'] and round_data['returned'] == 4 and round_data['distinct_sources'] == 2
              and [q['id'] for q in brief['open_questions']] == ['config'], 'Supplementary or duplicate evidence')
        replies = [dict(assignment=m['assignment'], control=m['control'], opinion=m['opinion'],
                        author_sha256=m['session'], rationale='The cited cases support the recorded assessment.')
                   for m in round_data['members'].values()]
        reference = offline(dict(self.fixture, panel=dict(self.base, replies=replies)), self.public)
        check(reference['panel']['closing']['id'] == round_data['closing']['assignment'],
              'Closing differs from formal reader')
        self.act(self.owner, dict(kind='close'), reason='requirements_unmet')
        with connected(self, self.close_id) as (client, _):
            call(client, 'status')
            verify(call(client, 'attest'), 'closing_prerequisites')
        with connected(self, self.owner, '--question', 'config', '--allow', 'configuration',
                       '--input', self.capture) as (client, _):
            result = verify(call(client, 'examine'), 'accepted')
            row = next(q for q in result['view']['questions'] if q['id'] == 'config')
            check(row['assessment']['reason'] == 'policy_match', 'Missing CONFIG comparison')
            verify(call(client, 'submit'), 'accepted')
        self.finish()
        audit = self.bound(self.owner, 'audit')['events']
        check(sum(e['operation'] == 'examine' and not e['replay'] for e in audit) == 5
              and CANARY not in json.dumps(audit), 'Wrong attempt count')
        print('PASS four formal roles, interruption, timeout, offline IDs, two sources, restart and pending CONFIG')

    def mixed(self):
        self.setup_round(['AUDIT'], mixed=True)
        self.start_round()
        check(set(self.seats) == {'AUDIT'} and self.view(self.owner)['panel']['excluded'] == ['tenant'],
              'Explicit exclusion received a seat')
        with connected(self, self.owner, '--question', 'tenant', *self.docs) as (client, _):
            rows = call(client, 'examine')['view']['questions']
            row = next(q for q in rows if q['id'] == 'tenant')
            check(row['proof']['scope'] == 'policy_exclusion', 'Manager could not record an exclusion')
            verify(call(client, 'submit'), 'child_reply_required')
        self.answer('AUDIT')
        with connected(self, self.owner, '--question', 'tenant', *self.docs) as (client, _):
            verify(call(client, 'submit'), 'accepted')
        row = self.view(self.seats['AUDIT'])['questions'][0]
        check(row['assessment']['sources'] == 2, 'Multiple applicable sources lost')
        self.closer(accept=False)
        with connected(self, self.close_id) as (client, _):
            call(client, 'status')
            verify(call(client, 'attest'), 'closing_prerequisites')
        denied = self.act(self.owner, dict(kind='close'), reason='requirements_unmet')
        check(any(g['reason'] == 'panel_hold' for g in denied['requirements']), 'Closing hold lost')
        print('PASS explicit exclusion, two applicable sources and independent closing hold')

    def cancellation(self):
        self.setup_round(['BUILD'], nested=True)
        self.start_round()
        seat = self.seats['BUILD']
        self.event(seat, self.action('BUILD', 'gap', reason='interrupted'))
        check(not self.view(seat)['can_delegate'], 'Interrupted delegation advertised')
        self.act(seat, grant('build', question='build'), 'held-child', reason='panel_held')
        self.act(self.owner, dict(kind='revoke', target=seat))
        self.bound(seat, 'show', reason='revoked')
        denied = self.act(self.owner, dict(kind='close'), reason='requirements_unmet')
        check(any(g['reason'] == 'panel_cancelled' for g in denied['requirements']), 'Cancellation lost')
        print('PASS cancellation, held delegation and revoked participant')

    def refusal(self):
        self.setup_round(['BUILD','AUDIT'])
        self.start_round()
        self.answer('BUILD', 'dispute')
        seat = self.seats['AUDIT']
        self.event(seat, self.action('AUDIT', 'gap', reason='refused'))
        self.event(seat, self.action('AUDIT', 'resume'), reason='panel_held')
        step = self.action('AUDIT', 'opinion', opinion='supports', citation='a'*64)
        self.event(seat, step, reason='panel_held')
        brief = self.bound(self.owner, 'brief')['brief']
        check(brief['panel']['returned'] == 1 and not brief['panel']['closing']
              and any(g['reason'] == 'disputed' for g in brief['requirements'])
              and any(g.get('gap') == 'refused' for g in brief['requirements']), 'Gap or dispute lost')
        self.act(self.owner, dict(kind='close'), reason='requirements_unmet')
        self.act(self.owner, dict(kind='end_with_gaps'))
        print('PASS distinct refusal and disagreement, no automatic retry, terminal gaps')


if __name__ == '__main__':
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        p = Panel(Path(tmp).resolve(), Path(sys.argv[1]).resolve(strict=True))
        try:
            p.launch()
            p.build_only()
            p.full()
            p.refusal()
            p.mixed()
            p.cancellation()
        finally:
            p.cleanup()
