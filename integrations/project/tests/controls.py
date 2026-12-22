"""Exercise formal control records in a disposable project and compare with the offline CLI."""
import base64
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from build import CANARY, SOURCE, call, check, connected, digest, encode, grant, sign, verify
from configuration import Configuration, DEPLOYMENT
from ledger import plan
from managed import authority

ROOT = Path(__file__).resolve().parents[3]
FIXTURES = ROOT / 'tests/fixtures/controls'
RAW = (FIXTURES / 'cases.json').read_bytes()
CASES = json.loads(RAW)
KEY = (FIXTURES / 'issuer.pub').read_bytes()
KEY_ID = digest(base64.b64decode(KEY))
BUILD_ID = CASES['release_sha256']
TRUST = dict(fixture=True, plan_id=CASES['checks'][0]['claim']['plan_id'], issuer_sha256=KEY_ID)
EXPECTED = dict(TENANT='verified_pass', SESSION='reported_failure', AUDIT='verified_pass', BUILD='verified_pass')


def offline(document, public_key=KEY):
    reader = Path(os.environ.get('CARGO_TARGET_DIR', ROOT / 'target')) / 'debug/scorchkit'
    return json.loads(subprocess.check_output([reader, 'review-controls', '--fixture',
                                               '--issuer-key', public_key.decode().strip()],
                                              input=encode(document), timeout=20))


def question(control, raw=RAW):
    return dict(id=control.lower(), criterion=dict(kind='controls', control=control,
                                                     sha256=digest(raw), record=digest(KEY)))


class Controls(Configuration):
    def launch(self):
        self.deployment = dict(DEPLOYMENT, build=BUILD_ID)
        self.begin(build=dict(id=BUILD_ID, components=['web']), deployment=self.deployment, control_policy=TRUST)

    def selection(self, control, raw=RAW, key=KEY):
        cases = self.folder / '.local/cases.json'
        issuer = self.folder / '.local/issuer.pub'
        cases.write_bytes(raw)
        issuer.write_bytes(key)
        return ['--question', control.lower(), '--allow', 'controls', '--input', cases, '--record', issuer]

    def parity(self):
        check(offline(CASES)['coverage'] == EXPECTED, 'Foundation cases changed')
        owner = 'formal'
        self.protected(owner, [question(c) for c in EXPECTED], limit=4)
        self.act(owner, grant('config', question='session'), 'other', reason='role_not_permitted')
        self.act(owner, grant('tenant', question='build'), 'other', reason='role_not_permitted')
        results = {}
        for control, outcome in EXPECTED.items():
            args = self.selection(control)
            role = control.lower()
            self.act(owner, grant(role, question=role), role)
            with connected(self, role, *args) as (client, names):
                check('assignment_examine' in names and 'assignment_submit' in names, 'Missing role operations')
                answer = call(client, 'examine')
                row, = answer['view']['questions']
                result = row['assessment']
                check(result['control'] == control and result['coverage'] == outcome
                      and result['verified'] == (outcome == 'verified_pass') and result['input'] == digest(RAW)
                      and result['issuer'] == KEY_ID and result['plan_id'] == TRUST['plan_id']
                      and result['sources'] == 1 and result['fixture'], 'Different adjudication')
                check(call(client, 'examine')['replay'], 'Lost retry')
                if outcome == 'verified_pass':
                    check(row['proof']['scope'] == 'formal_control', 'Wrong proof')
                    verify(call(client, 'submit'), 'accepted')
                else:
                    check(not row['proof'] and result['cases']['failed'] == ['sign_out'], 'Wrong failure')
                results[control] = result
        self.act(owner, dict(kind='close'), reason='requirements_unmet')
        self.cli('down')
        self.cli('up')
        brief = self.bound(owner, 'brief')['brief']
        check({e['assessment']['control']: e['assessment'] for e in brief['observed']} == results
              and len(brief['open_questions']) == 1, 'Cross-restart assessment mismatch')
        audit = self.bound(owner, 'audit')['events']
        check(sum(r['operation'] == 'examine' and not r['replay'] for r in audit) == 4, 'Wrong attempt count')
        text = json.dumps([brief, audit]) + (self.folder / '.local/activity.ndjson').read_text()
        check(all(x not in text for x in [CANARY, 'sample/checkout', 'sample0', KEY.decode().strip(),
                                         CASES['checks'][0]['signature']]), 'Raw record disclosure')
        print('PASS identical offline and assigned project results, four roles, failed sign-out, audit and replay')
        return owner, results

    def gaps(self):
        for index, item in enumerate(CASES['checks']):
            for i in range(len(item['claim']['cases'])):
                doc = copy.deepcopy(CASES)
                claim = doc['checks'][index]['claim']
                removed = claim['cases'].pop(i)['case']
                result = self.one('controls', encode(doc), record=KEY, control=claim['control'])
                check(result['cases']['missing'] == [removed] and result['reason'] == 'incomplete'
                      and not result['verified'], 'Missing case not surfaced')
        doc = copy.deepcopy(CASES)
        doc['checks'][2]['claim']['cases'][0]['result'] = 'skipped'
        result = self.one('controls', encode(doc), record=KEY, control='AUDIT')
        check(result['cases']['skipped'] == ['attribution'] and result['reason'] == 'incomplete',
              'Skipped attribution lost')
        failure = copy.deepcopy(CASES['checks'][0])
        failure['claim']['cases'][1]['result'] = 'failed'
        doc = dict(CASES, checks=CASES['checks'] + [failure])
        result = self.one('controls', encode(doc), record=KEY, control='TENANT')
        check(result['reason'] == 'conflict' and result['sources'] == 1 and result['reports'] == 2,
              'Dissent treated as second source')
        check(self.one('controls', RAW, control='AUDIT')['reason'] == 'unverified', 'No issuer')
        wrong = copy.deepcopy(CASES)
        wrong['checks'][0]['claim']['evidence'] = '9' * 64
        result = self.one('controls', encode(wrong), record=KEY, control='TENANT')
        check(not result['verified'] and result['issues'] == ['missing_test_binding'], 'Missing artifact')
        check(self.one('controls', encode(dict(CASES, project='sample/different')), record=KEY,
                       control='BUILD')['reason'] == 'wrong_plan', 'Foreign project')
        unrelated = copy.deepcopy(CASES['checks'][3])
        unrelated['claim'].update(build='e' * 64, inventory='9' * 64, cases=[])
        doc = dict(CASES, checks=CASES['checks']+[unrelated])
        result = self.one('controls', encode(doc), record=KEY, control='BUILD')
        check(result['reason'] == 'verified_pass' and result['reports'] == result['rejected'] == 1
              and not result['cases']['missing'] and result['inventory'] == '5' * 64
              and result['issues'] == ['wrong_build'], 'Foreign build entered current totals')
        replacement = dict(prior='1'*64, current='2'*64)
        doc = dict(CASES, replacements=[replacement])
        result = self.one('controls', encode(doc), record=KEY, control='TENANT')
        source = digest(encode(['scorchkit.control-check/v1', CASES['checks'][0]['claim']]))
        check(result['reason'] == 'needs_reassessment' and result['replacement'] ==
              dict(count=1, dependency=replacement['prior'], check=source), 'Missing replacement trace')
        print('PASS each missing case, skipped attribution, conflicting views, unverified, artifact and project')

    def invalid(self):
        a = question('TENANT')
        for b in [dict(a, id='second'), question('SESSION', RAW+b' ')]:
            self.open(plan(self.uid, self.rev, [a, b]), fail=True)
        for raw in (encode(dict(CASES, notes=[dict(summary=CANARY)])), RAW + RAW,
                    RAW.replace(b'"checks":', b'"checks":[],"checks":')):
            check(self.one('controls', raw, record=KEY, control='TENANT')['status'] == 'open', 'Extra content')
        owner, _, args = self.prepare('controls', RAW.ljust(524289, b' '), record=KEY, control='TENANT')
        self.cli('managed', 'brief', '--authority', authority(owner), *args, fail=True)
        check(self.view(owner)['remaining'] == 1, 'Excess input spent call')
        result = self.one('controls', RAW.ljust(524288, b' '), record=KEY, control='TENANT')
        check(result['verified'], 'Boundary refused')
        print('PASS mixed selections, repeated control, unknown fields, duplicate keys and 512 KiB limit')

    def withdraw(self, owner, results):
        self.advance(control_policy=dict(TRUST, issuer_sha256=None))
        stale = self.bound(owner, 'show', reason='plan_not_current')['stale']
        check({s['citation'] for s in stale} == {r['citation'] for r in results.values()}, 'Lost prior evidence')
        result = self.one('controls', RAW, record=KEY, control='TENANT')
        check(result['reason'] == 'unverified' and result['issuer_status'] == 'not_current'
              and result['issuer'] == KEY_ID, 'Withdrawn issuer supported pass')
        self.advance(control_policy=TRUST, components=[dict(id='web', source='c' * 40)])
        check(self.one('controls', RAW, record=KEY, control='TENANT')['reason'] == 'wrong_revision',
              'Superseded source')
        self.advance(components=[dict(id='web', source=SOURCE)], control_policy=None)
        check(self.one('controls', RAW, record=KEY, control='AUDIT')['reason'] == 'missing_control_policy',
              'Absent policy allowed approval')
        print('PASS policy withdrawal, original citations, source replacement and absent policy')

    def exclusions(self):
        doc = dict(CASES, controls=[dict(id='TENANT', exclude='single_tenant')], checks=[])
        policy = dict(TRUST, plan_id=offline(doc)['plan_id'])
        self.advance(control_policy=policy)
        owner, view, args = self.prepare('controls', encode(doc), control='TENANT')
        row, = self.examine(owner, view, args)['view']['questions']
        check(row['assessment']['exclusion'] == 'single_tenant' and not row['assessment']['verified']
              and row['proof']['scope'] == 'policy_exclusion', 'Exclusion counted as verified')
        brief = self.bound(owner, 'brief')['brief']
        check(brief['stop'] == brief['next']['action'] == 'confirm_applicable_controls',
              'An exclusively excluded plan appeared satisfied')
        self.act(owner, dict(kind='close'), reason='requirements_unmet')
        check(self.one('controls', encode(doc), control='AUDIT')['reason'] == 'not_selected', 'Undeclared control')
        doc['controls'][0]['exclude'] = 'stateless'
        check(self.one('controls', encode(doc), control='TENANT')['reason'] == 'invalid_exclusion',
              'Mismatched exclusion')
        print('PASS exact exclusion, incompatible reason and unselected control')

    def no_release(self):
        doc = dict(CASES, checks=[], release_sha256=None, controls=[dict(id='TENANT'),
                   dict(id='BUILD', exclude='no_release')])
        pin = offline(doc)['plan_id']
        claim = dict(CASES['checks'][0]['claim'], plan_id=pin, build=None)
        raw, issuer = sign(claim, domain='scorchkit.control-check/v1')
        signed = json.loads(raw)
        key = signed.pop('key').encode()
        doc['checks'] = [signed]
        self.advance(control_policy=dict(TRUST, plan_id=pin, issuer_sha256=issuer), build=None, deployment=None)
        result = self.one('controls', encode(doc), record=key, control='TENANT')
        check(result['coverage'] == 'verified_pass' and not result['verified']
              and result['reason'] == 'missing_build', 'An unbound result established a project pass')
        result = self.one('controls', encode(doc), record=key, control='BUILD')
        check(result['reason'] == 'excluded' and result['exclusion'] == 'no_release'
              and not result['verified'], 'Explicit no-release decision lost')
        print('PASS missing build prevents current assurance while preserving explicit no-release exclusion')

    def producer(self):
        producer = dict(identity_sha256='2'*64, executable_sha256='3'*64, rules_sha256='4'*64)
        producer_id = digest(encode(['scorchkit.producer/v1', producer]))
        doc = dict(CASES, approved_producers=[producer], checks=[])
        pin = offline(doc)['plan_id']
        claim = dict(CASES['checks'][2]['claim'], plan_id=pin, producer_id=producer_id)
        raw, issuer = sign(claim, domain='scorchkit.control-check/v1')
        signed = json.loads(raw)
        pub = signed.pop('key').encode()
        doc['checks'] = [signed]
        policy = dict(TRUST, plan_id=pin, issuer_sha256=issuer)
        self.advance(control_policy=policy)
        check(self.one('controls', encode(doc), record=pub, control='AUDIT')['verified'], 'Approved producer')
        self.advance(control_policy=dict(policy, revoked_producers=[producer_id]))
        result = self.one('controls', encode(doc), record=pub, control='AUDIT')
        check(result['reason'] == 'needs_reassessment' and not result['verified'], 'Producer withdrawal lost')
        trace = result['withdrawal']
        check(trace == dict(count=1, dependency=producer_id, check=digest(encode(['scorchkit.control-check/v1',claim])))
              and 'replacement' not in result, 'Missing producer dependency')
        print('PASS approved producer, separate issuer and subsequent producer withdrawal')


if __name__ == '__main__':
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        p = Controls(Path(tmp).resolve(), Path(sys.argv[1]).resolve(strict=True))
        try:
            p.launch()
            prior = p.parity()
            p.gaps()
            p.invalid()
            p.withdraw(*prior)
            p.exclusions()
            p.producer()
            p.no_release()
        finally:
            p.cleanup()
