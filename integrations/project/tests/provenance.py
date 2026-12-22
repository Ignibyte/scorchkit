"""Public, local release verification and declaration coverage in a disposable project."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from build import (Assurance, BUILD, CANARY, SOURCE, call, check, connected, digest,
                   encode, grant, sign, verify)
from sbom import spdx
from managed import authority

DOMAIN = 'scorchkit.release/v1'
PRODUCER = digest(encode(['scorchkit.producer/v1', dict(
    identity_sha256=digest(b'fictional publisher'), executable_sha256=digest(b'fixture executable'),
    rules_sha256=digest(b'fixture rules'))]))


def inventory(*licenses):
    doc = spdx()
    demo = doc['packages'][0]
    doc['packages'] = []
    for index, license_id in enumerate(licenses):
        entry = dict(demo, name=CANARY + str(index), SPDXID=f'SPDXRef-demo-{index}')
        if license_id is not None:
            entry['licenseDeclared'] = license_id
        doc['packages'].append(entry)
    return encode(doc)


def fixture(trial, data, **changes):
    # The existing test-only issuer runs outside the kit. Supply only public verification material.
    record, pin = sign(dict(producer=PRODUCER, artifact=trial.claim(data, **changes)), DOMAIN)
    return record, dict(issuer=pin, producer=PRODUCER, valid_from=1, valid_until=int(time.time()) + 7200,
                        withdrawn=False)


def check_sqv(env):
    image = (Path(__file__).resolve().parents[1] / 'runtime/src/worker.id').read_text().strip()
    command = ['docker', 'run', '--pull', 'never', '-i', '--rm', '--network', 'none', '--read-only',
               '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--pids-limit', '16',
               '--memory', '96m', '--user', '65534:65534', '--entrypoint', '/usr/bin/sqv', image]
    version = subprocess.check_output([*command, '--version'], env=env, timeout=20)
    check(version.startswith(b'sqv 1.5.0 '), 'Unreviewed version')
    invalid = (b'-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nOrigin: Fictional fixture\n'
               b'-----BEGIN PGP SIGNATURE-----\n\nAAAA\n-----END PGP SIGNATURE-----\n')
    result = subprocess.run([*command, '--keyring=/usr/share/keyrings/kali-archive-keyring.pgp',
                             '--output=/dev/null', '--cleartext', '-'], input=invalid, capture_output=True,
                            timeout=20, env=env)
    check(result.returncode == 1 and b'Malformed packet' in result.stderr and not result.stdout,
          'Expected a malformed OpenPGP rejection')
    print('PASS pinned sqv version and malformed fixture rejection only')


class Provenance(Assurance):
    def approved(self):
        data = inventory('MIT', None, 'NOASSERTION')
        record, trust = fixture(self, data)
        owner, view, args = self.prepare('provenance', data, profile='release', record=record, trust=trust)
        self.act(owner, grant(question='evidence'), 'reviewer')
        check(self.bound(owner, 'brief', *args)['brief']['check']['eligible'], 'Missing approved check')
        with connected(self, 'reviewer', *args) as (client, names):
            check('assignment_examine' in names, 'Wrong BUILD scope')
            answer = call(client, 'examine')
            item = answer['view']['questions'][0]
            report = item['assessment']
            check(report['subject'] == dict(release='release-1', component='web', build=BUILD, source=SOURCE,
                                            revision=self.rev) and report['issuer'] == trust['issuer']
                  and report['input'] == digest(data) and report['statement_bytes'] == 'matched'
                  and report['status'] == 'established' and report['binding'] == 'verified'
                  and report['producer'] == PRODUCER and report['trust'] == 'approved'
                  and report['licenses']['coverage'] == 'gap' and report['legal_assessment'] is False
                  and item['proof']['citation'] == report['citation'], 'Wrong release or declarations')
            check(call(client, 'examine')['replay'], 'Missing replay')
            verify(call(client, 'submit'), 'accepted')
        self.cli('down')
        self.cli('up')
        brief = self.bound(owner, 'brief')['brief']
        check(brief['observed'][0]['assessment'] == report, 'Lost binding')
        journal = self.bound(owner, 'audit')['events']
        check(sum(r['operation'] == 'examine' and r['replay'] is False for r in journal) == 1, 'Extra spend')
        text = json.dumps([answer, brief, journal]) + (self.folder / '.local/activity.ndjson').read_text()
        check(all(value not in text for value in [CANARY, str(self.root), json.loads(record)['signature'],
                                                  json.loads(record)['key']]), 'Raw evidence disclosed')
        print('PASS pinned issuer, producer, exact release and independent license gap over MCP, replay and restart')

    def adverse(self):
        data = inventory('MIT')
        record, trust = fixture(self, data)
        now = int(time.time())
        for expected, policy in [
            ('missing_trust', None), ('unverified_issuer', dict(trust, issuer='d' * 64)),
            ('wrong_producer', dict(trust, producer='e' * 64)), ('withdrawn_producer', dict(trust, withdrawn=True)),
            ('expired_policy', dict(trust, valid_until=now-1)), ('policy_not_active', dict(trust, valid_from=now+3600)),
            ('insufficient_validity', dict(trust, valid_until=now+500))
        ]:
            report = self.one('provenance', data, record=record, profile='release', trust=policy)
            check(report['binding'] == 'unresolved' and report['status'] == 'open'
                  and report['reason'] == expected and report['licenses']['coverage'] == 'declared', expected)
        for changes, expected in [(dict(build='e' * 64), 'wrong_build'), (dict(release='release-0'), 'wrong_release'),
                                  (dict(project='7' * 32), 'wrong_release')]:
            other, pin = fixture(self, data, **changes)
            report = self.one('provenance', data, record=other, profile='release', trust=pin)
            check(report['reason'] == expected and report['issuer'] == pin['issuer']
                  and report['binding'] == 'unresolved' and 'subject' not in report, 'Issuer promoted wrong scope')
        changed = self.one('provenance', data + b' ', record=record, profile='release', trust=trust)
        check(changed['statement_bytes'] == 'mismatch' and changed['reason'] == 'wrong_inventory'
              and changed['status'] == 'open', 'Altered bytes')
        wrong = json.loads(record)
        wrong['claim']['artifact']['source'] = '8' * 40
        for bad, expected in [(encode(wrong), 'unverified_issuer'), (b'[]', 'invalid_statement'),
                              (None, 'missing_provenance')]:
            row = self.one('provenance', data, record=bad, profile='release', trust=trust)
            check(row['reason'] == expected and row['issuer'] is None, 'Wrong signature decision')
        print('PASS altered bytes, wrong producer, wrong release, wrong issuer, expiry, incomplete and withdrawn policy')

    def coverage(self):
        data = inventory('MIT', 'Apache-2.0', 'MIT')
        okay = self.one('provenance', data, profile='licenses')
        check(okay['status'] == 'established' and okay['licenses']['distinct'] == 2
              and okay['licenses']['mixed'] and okay['binding'] == 'not_requested', 'Mixed declarations')
        mixed = inventory(None, 'MIT', 'NOASSERTION', 'NONE', 'Custom', 'MIT OR ISC', ['MIT'])
        report = self.one('provenance', mixed, profile='licenses')
        check(report['reason'] == 'declaration_gap' and report['licenses'] == dict(
            coverage='gap', packages=7, recognized=1, missing=1, unasserted=2,
            ambiguous=3, distinct=1, mixed=False), 'Missing or ambiguous declarations')
        for bad in (b'{}', inventory(), data.replace(b'"licenseDeclared":"MIT"',
                                                   b'"licenseDeclared":"MIT","licenseDeclared":"MIT"')):
            check(self.one('provenance', bad, profile='licenses')['status'] == 'open', 'Invalid inventory')
        exceptions = inventory('Classpath-exception-2.0', 'Linux-syscall-note')
        gap = self.one('provenance', exceptions, profile='licenses')
        check(gap['reason'] == 'declaration_gap' and gap['licenses']['ambiguous'] == 2
              and gap['licenses']['recognized'] == 0, 'Exception treated as license')
        unsupported = b'{"fixture":true}'
        record, trust = fixture(self, unsupported)
        bound = self.one('provenance', unsupported, profile='release', record=record, trust=trust)
        check(bound['binding'] == 'verified' and bound['licenses']['coverage'] == 'unsupported_document',
              'Unsupported declaration coverage omitted')
        owner, _, args = self.prepare('provenance', data, profile='licenses')
        self.cli('managed', 'config', '--authority', authority(owner), '--host', 'codex',
                 *args, '--record', args[5], fail=True)
        check(self.view(owner)['remaining'] == 1, 'Extra document accepted')
        for label in ('openpgp', 'cosign', 'reuse'):
            owner, view, args = self.prepare('provenance', data, profile=label)
            check_info = self.bound(owner, 'brief', *args)['brief']['check']
            check(not check_info['installed'] and not check_info['eligible'] and check_info['may_record_gap'],
                  'Unavailable adapter eligible')
            row = self.examine(owner, view, args)['view']['questions'][0]
            check(row['assessment']['reason'] == check_info['unavailable'] and row['proof'] is None
                  and row['assessment']['separate_profiles'] == ['release', 'licenses'],
                  'Unavailable adapter contributed proof')
        print('PASS declared, mixed, missing, ambiguous and withheld adapter coverage')


if __name__ == '__main__':
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        p = Provenance(Path(tmp).resolve(), Path(sys.argv[1]).resolve(strict=True))
        try:
            check_sqv(p.env)
            p.begin()
            p.approved()
            p.coverage()
            p.adverse()
        finally:
            p.cleanup()
