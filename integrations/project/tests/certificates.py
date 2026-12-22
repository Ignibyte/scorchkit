"""Date-only assessment of two fictional public certificates. No private key or live endpoint."""
import json
import os
from pathlib import Path
import ssl
import sys
import tempfile

from build import CANARY, call, check, connected, digest, grant, verify
from capabilities import invoke
from configuration import Configuration, DEPLOYMENT
from ledger import plan
from managed import authority

FIXTURES = Path(__file__).parent / 'fixtures/certificates'
PEM, REPLACEMENT = [(FIXTURES / f'fictional-{n}.pem').read_bytes() for n in (1, 2)]
DER = ssl.PEM_cert_to_DER_cert(PEM.decode())
FIRST = 1797934244
LAST = FIRST + 365 * 86400
WINDOW = 30 * 86400
WARNING = LAST - WINDOW
RULE = dict(deployment=DEPLOYMENT['id'], environment='qa', reference_time=FIRST, warning_seconds=WINDOW)


class Dates(Configuration):
    def clock(self):
        refs = set()
        for instant, state, transition in [
            (FIRST - 1, 'not_yet_valid', FIRST),
            (FIRST, 'current', WARNING),
            (WARNING - 1, 'current', WARNING),
            (WARNING, 'expiring_soon', LAST + 1),
            (LAST, 'expiring_soon', LAST + 1),
            (LAST + 1, 'expired', None)
        ]:
            report = self.one('certificates', DER, **dict(RULE, reference_time=instant))
            check(report['reference_time'] == instant and report['reason'] == state
                  and report['next_transition'] == transition and report['revision'] == self.rev
                  and report['certificate'] == digest(DER) and report['not_before'] == FIRST
                  and report['not_after'] == LAST and report['reader'] == 'x509-parser/0.16.0'
                  and (report['status'] == 'established') == (state == 'current'), 'Incorrect date result')
            refs.add(report['citation'])
        check(len(refs) == 6, 'Different clocks reused an earlier decision')
        early = self.one('certificates', PEM, **dict(RULE, warning_seconds=366 * 86400))
        check(early['reason'] == 'expiring_soon' and early['next_transition'] == LAST + 1,
              'Warning longer than certificate lifetime')
        permanent = self.one('certificates', (FIXTURES / 'maximum.pem').read_bytes(),
                             **dict(RULE, reference_time=253402300799))
        check(permanent['reason'] == 'expiring_soon' and permanent['next_transition'] is None,
              'Next clock not representable')
        print('PASS fixed validity endpoints, inclusive warning threshold and fresh citations at one revision')

    def assigned(self):
        owner, view, args = self.prepare('certificates', PEM, **RULE)
        self.act(owner, grant(question='evidence'), 'other', reason='role_not_permitted')
        self.act(owner, grant(role='config', question='evidence'), 'dates')
        path = Path(args[5])
        path.rename(path.with_suffix('.saved'))
        with connected(self, 'dates', *args) as (_, names):
            check('assignment_examine' not in names, 'Missing document offered')
        path.with_suffix('.saved').rename(path)
        with connected(self, 'dates', *args) as (client, names):
            check('assignment_examine' in names, 'Date reader missing')
            path.write_bytes(REPLACEMENT)
            check(invoke(client, 'assignment_examine')['result']['isError'], 'Changed file accepted')
        check(self.view(owner)['remaining'] == 1, 'Changed input spent a call')
        path.write_bytes(PEM)
        with connected(self, 'dates', *args) as (client, _):
            result = call(client, 'examine')
            row, = result['view']['questions']
            report = row['assessment']
            check(row['proof']['scope'] == 'supplementary_dates' and report['input'] == digest(PEM)
                  and report['certificate'] == digest(DER) and report['reason'] == 'current', 'Incorrect scope')
            check(call(client, 'examine')['replay'], 'No replay')
            verify(call(client, 'submit'), 'accepted')
        self.cli('down')
        self.cli('up')
        brief = self.bound(owner, 'brief')['brief']
        check(brief['observed'][0]['assessment'] == report, 'Lost review')
        audit = self.bound(owner, 'audit')['events']
        check(sum(r['operation'] == 'examine' and not r['replay'] for r in audit) == 1, 'Wrong call count')
        text = json.dumps([result, brief, audit]) + (self.folder / '.local/activity.ndjson').read_text()
        check(all(x not in text for x in (PEM.decode().splitlines()[1], CANARY, str(self.folder))),
              'Unexpected disclosure')
        print('PASS CONFIG, missing and changed selection, MCP replay, public dates, audit and restart')
        return owner, report

    def invalid(self):
        marker = b'-----BEGIN ' + b'PRIVATE KEY-----\n' + CANARY.encode() + b'\n'
        for raw in (marker, marker + PEM, PEM + marker, PEM + REPLACEMENT, DER + DER, DER[:-1],
                    PEM.replace(b'CERTIFICATE', b'OTHER'), PEM + b'\n', marker.ljust(16384, b' ')):
            owner, view, args = self.prepare('certificates', raw, **RULE)
            row, = self.examine(owner, view, args)['view']['questions']
            check(not row['proof'] and row['assessment']['reason'] == 'invalid_public_certificate'
                  and 'certificate' not in row['assessment'], 'Unrecognized document accepted')
            audit = self.bound(owner, 'audit')['events']
            check(CANARY not in json.dumps(audit) and CANARY not in (self.folder / '.local/activity.ndjson').read_text(),
                  'Material in history')
        owner, _, args = self.prepare('certificates', PEM.ljust(16385, b' '), **RULE)
        self.cli('managed', 'brief', '--authority', authority(owner), *args, fail=True)
        check(self.view(owner)['remaining'] == 1, 'Over-limit read')
        for changes in (dict(reference_time=-1), dict(warning_seconds=0), dict(warning_seconds=366*86400+1)):
            rule = dict(RULE, kind='certificates', sha256=digest(PEM), **changes)
            self.open(plan(self.uid, self.rev, [dict(id='evidence', criterion=rule)]), fail=True)
        print('PASS private, mixed, multiple, malformed, truncated, bounded and invalid plan cases')

    def revise(self, owner, original):
        new = self.one('certificates', REPLACEMENT, **RULE)
        check(new['certificate'] != original['certificate'] and new['citation'] != original['citation']
              and self.view(owner)['questions'][0]['assessment'] == original, 'Earlier reference changed')
        self.advance(deployment=dict(DEPLOYMENT, id='deploy-2'))
        stale = self.bound(owner, 'show', reason='plan_not_current')['stale']
        check(stale[0]['citation'] == original['citation'], 'Missing stale citation')
        check(self.one('certificates', PEM, **RULE)['reason'] == 'wrong_deployment', 'Prior deployment accepted')
        rule = dict(RULE, deployment='deploy-2')
        check(self.one('certificates', PEM, **dict(rule, environment='prod'))['reason'] == 'wrong_environment',
              'QA used as production')
        check(self.one('certificates', PEM, **rule)['reason'] == 'current', 'Fresh deployment refused')
        self.advance(deployment=dict(id='deploy-2', environment='qa'))
        check(self.one('certificates', PEM, **rule)['reason'] == 'missing_scope', 'Missing build link')
        self.advance(deployment=DEPLOYMENT, build=dict(id=DEPLOYMENT['build'], components=[]))
        check(self.one('certificates', PEM, **RULE)['reason'] == 'wrong_build', 'Subject not in build')
        print('PASS replacement, original citation, deployment change and environment isolation')


if __name__ == '__main__':
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        p = Dates(Path(tmp).resolve(), Path(sys.argv[1]).resolve(strict=True))
        try:
            p.begin(deployment=DEPLOYMENT)
            p.clock()
            prior = p.assigned()
            p.invalid()
            p.revise(*prior)
        finally:
            p.cleanup()
