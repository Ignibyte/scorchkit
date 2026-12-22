"""Supplementary configuration evidence with fictional deployment labels and no HTTP input."""
import json
import os
from pathlib import Path
import sys
import tempfile
import time

from build import Assurance, BUILD, CANARY, call, check, connected, digest, encode, grant, request, verify
from ledger import plan
from managed import authority
from capabilities import invoke

DEPLOYMENT = dict(id='deploy-1', environment='qa', build=BUILD)
RULE = dict(header='x-frame-options', expected='deny', response_class='success', max_age_seconds=3600)
FIELD = dict(name='X-FrAmE-Options', value=' DENY\t')


def metadata(p, intent=False, **changes):
    doc = dict(schema='scorchkit.settings/v1' if intent else 'scorchkit.headers/v1',
               scope=dict(project=p.uid, revision=p.rev, policy=p.policy, subject='web', build=BUILD,
                          deployment=p.deployment['id'], environment=p.deployment['environment']),
               response_class='success', headers=[FIELD])
    if not intent:
        doc.update(captured_at=int(time.time()), complete=True)
    return dict(doc, **changes)


class Configuration(Assurance):
    policy = 'rules-1'
    deployment = DEPLOYMENT

    def protected(self, owner, questions, **options):
        return super().protected(owner, questions, policy=self.policy, **options)

    def advance(self, **changes):
        path = self.folder / '.local/release.json'
        doc = dict(json.loads(path.read_bytes()), **changes)
        path.write_bytes(encode(doc))
        args = [path, '--parent', self.rev]
        approval = self.cli('footprint', 'preview', *args)['approval']
        self.rev = self.cli('footprint', 'apply', *args, '--approval', approval)['identity']
        self.deployment, self.policy = doc['deployment'], doc['policy']

    def classes(self):
        data = metadata(self)
        raw = encode(data)
        evidence = self.folder / '.local/capture.json'
        evidence.write_bytes(raw)
        criterion = dict(kind='configuration', sha256=digest(raw), **RULE)
        questions = [dict(id='first', criterion=criterion),
                     dict(id='second', criterion=dict(criterion, response_class='redirect'))]
        owner = 'operator'
        view = self.protected(owner, questions, limit=2)
        self.act(owner, grant(role='build', question='first'), 'other', reason='role_not_permitted')
        self.act(owner, grant(role='config', question='first'), 'config')
        args = ['--question', 'first', '--allow', 'configuration', '--input', evidence]
        check(self.bound(owner, 'brief', *args)['brief']['check']['eligible'], 'Not callable')
        with connected(self, 'config', *args) as (client, names):
            check('assignment_examine' in names and 'assignment_submit' in names, 'Wrong assignment')
            answer = call(client, 'examine')
            row, = answer['view']['questions']
            report = row['assessment']
            check(report['deployment'] == DEPLOYMENT['id'] and report['policy'] == self.policy
                  and report['environment'] == 'qa' and report['reason'] == 'policy_match'
                  and report['observed'] == 'deny' and report['scope'] == 'supplementary'
                  and report['response_class'] == 'success' and report['capture'] == digest(raw)
                  and row['proof']['citation'] == report['citation'], 'Wrong deployment or policy')
            check(call(client, 'examine')['replay'], 'Lost retry')
            verify(call(client, 'submit'), 'accepted')
        args[1] = 'second'
        result = self.examine(owner, dict(identity=self.view(owner)['head']), args)
        first, second = result['view']['questions']
        check(first['proof'] and not second['proof'] and second['assessment']['reason'] == 'wrong_response_class',
              'Class crossed')
        self.act(owner, dict(kind='close'), reason='requirements_unmet')
        self.cli('down')
        self.cli('up')
        brief = self.bound(owner, 'brief')['brief']
        check(brief['observed'][0]['assessment'] == report and len(brief['open_questions']) == 1,
              'Class evidence lost')
        print('PASS CONFIG role, normalized token, separate response classes, replay, closure and restart')
        return owner, data, report

    def cases(self):
        for extra, reason in [
            (dict(headers=[]), 'missing_field'),
            (dict(headers=[dict(name=RULE['header'], value=None)]), 'explicit_absence'),
            (dict(headers=[dict(FIELD, value='sameorigin')]), 'policy_mismatch'),
            (dict(headers=[FIELD, dict(FIELD, name='x-frame-options')]), 'ambiguous_field'),
            (dict(complete=False), 'incomplete_capture'),
            (dict(captured_at=int(time.time())-604800), 'stale_capture'),
            (dict(captured_at=int(time.time())-3000), 'insufficient_freshness'),
            (dict(captured_at=int(time.time())+600), 'invalid_capture_time'),
            (dict(headers=[dict(name='Cookie', value=CANARY)]), 'unsupported_metadata'),
            (dict(headers=[dict(FIELD, value='https://example.invalid/' + CANARY)]), 'unsupported_metadata'),
            (dict(url=CANARY), 'invalid_metadata')
        ]:
            row = self.one('configuration', encode(metadata(self, **extra)), **RULE)
            check(row['status'] == 'open' and row['reason'] == reason, f'Expected {reason} got {row}')
        unrelated = [FIELD, dict(name='cache-control', value='private'), dict(name='CACHE-Control', value='public')]
        check(self.one('configuration', encode(metadata(self, headers=unrelated)), **RULE)['reason'] == 'policy_match',
              'An unrelated duplicate changed the selected question')
        absent = metadata(self, headers=[dict(FIELD, value=None)])
        check(self.one('configuration', encode(absent), **dict(RULE, expected='absent'))['reason'] == 'policy_match',
              'Explicit absence not recognized')
        raw = encode(metadata(self))
        owner, view, args = self.prepare('configuration', raw.ljust(16385, b' '), **RULE)
        self.cli('managed', 'brief', '--authority', authority(owner), *args, fail=True)
        check(self.view(owner)['remaining'] == 1, 'Oversized selection spent a call')
        owner, view, args = self.prepare('configuration', raw.ljust(16384, b' '), **RULE)
        with connected(self, owner, *args) as (client, names):
            check('assignment_examine' in names, 'Boundary rejected')
            Path(args[5]).write_bytes(raw.ljust(16385, b' '))
            check(invoke(client, 'assignment_examine')['result']['isError'], 'Changed selection allowed')
        check(self.view(owner)['remaining'] == 1, 'Changed input spent a call')
        for key in ('authorization', 'cookie', 'unknown'):
            rule = dict(RULE, kind='configuration', header=key, sha256=digest(raw))
            self.open(plan(self.uid, self.rev, [dict(id='evidence', criterion=rule)]), fail=True)
        check(self.one('configuration', raw.replace(b'"scope":', b'"scope":{},"scope":'), **RULE)['status'] == 'open',
              'Duplicate scope')
        row = self.one('configuration', raw, record=encode(metadata(self)), **RULE)
        check(row['reason'] == 'unresolved_intent', 'Capture passed as settings')
        print('PASS missing, explicit absence, repeated, different, partial, age and refused input cases')

    def changes(self, owner, data, report):
        observed = encode(metadata(self, headers=[dict(FIELD, value='sameorigin')]))
        intent = encode(metadata(self, True))
        result = self.one('configuration', observed, record=intent, **RULE)
        check(result['reason'] == 'intent_conflict' and result['observed'] == 'sameorigin'
              and result['declared'] == 'deny' and result['comparison'] == 'different'
              and result['next_owner'] == 'config' and result['capture'] == digest(observed)
              and result['intent'] == digest(intent), 'Overwritten disagreement')
        self.advance(deployment=dict(DEPLOYMENT, id='deploy-2', environment='production'))
        stale = self.bound(owner, 'show', reason='plan_not_current')['stale']
        check(any(s['question'] == 'first' and s['citation'] == report['citation'] for s in stale),
              'No stale reference')
        check(self.one('configuration', encode(data), **RULE)['reason'] == 'wrong_environment',
              'QA reused in production')
        old = encode(metadata(self))
        mgr, view, args = self.prepare('configuration', old, **RULE)
        receipt = self.examine(mgr, view, args)['view']['questions'][0]['assessment']
        self.advance(policy='rules-2')
        check(self.bound(mgr, 'show', reason='plan_not_current')['stale'][0]['citation'] == receipt['citation'],
              'Wrong policy reference')
        check(self.one('configuration', old, **RULE)['reason'] == 'stale_policy', 'Prior policy reused')
        check(self.one('configuration', encode(metadata(self)), record=encode(metadata(self, True)),
                       **RULE)['status'] == 'established', 'Fresh policy failed')
        capture = metadata(self)
        self.advance(deployment=dict(id='deploy-3', build=BUILD))
        capture['scope'].update(revision=self.rev, deployment='deploy-3')
        check(self.one('configuration', encode(capture), **RULE)['reason'] == 'missing_scope',
              'Unknown environment reported as a contradiction')
        print('PASS intent conflict, citations, deployment and policy change, stale references and fresh review')


if __name__ == '__main__':
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        p = Configuration(Path(tmp).resolve(), Path(sys.argv[1]).resolve(strict=True))
        try:
            p.begin(deployment=DEPLOYMENT)
            prior = p.classes()
            p.cases()
            p.changes(*prior)
        finally:
            p.cleanup()
