"""Fictional release binding and per-entry workspace comparisons through the installed kit."""
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from capabilities import CLI, check, invoke
from managed import Managed, authority, call, connected, grant, request, verify
from worker import FIXTURES

SOURCE = 'a' * 40
BUILD = 'b' * 64
CANARY = 'private-canary'

# Only the disposable fixture issuer uses Node. No signing key leaves this process.
SIGN = """
const {generateKeyPairSync,sign}=require('node:crypto');
const {privateKey,publicKey}=generateKeyPairSync('ed25519');
const msg=require('node:fs').readFileSync(0);
const key=publicKey.export({type:'spki',format:'der'}).subarray(-32);
console.log(JSON.stringify({key:key.toString('base64'),signature:sign(null,msg,privateKey).toString('base64')}));
"""


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':')).encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def sign(claim, domain='scorchkit.build/v1'):
    result = json.loads(subprocess.check_output(['node', '-e', SIGN],
                        input=digest(encode([domain, claim])).encode(), timeout=10))
    return encode(dict(result, claim=claim)), digest(base64.b64decode(result['key']))


def lockfile(local=17, external=589):
    members = [dict(name=CANARY + str(i), version='1.2.3', source=None) for i in range(local)]
    content = 'version = 4\n'
    for i in range(external):
        content += (f'[[package]]\nname="lib{i}"\nversion="2.0.0"\nsource="registry+fixture"\n'
                    f'checksum="{digest(str(i).encode())}"\n')
    for member in members:
        content += f'[[package]]\nname="{member["name"]}"\nversion="{member["version"]}"\n'
    return content.encode(), dict(schema='scorchkit.workspace/v1', source=SOURCE, members=members)


class Assurance(Managed):
    def begin(self, **extras):
        self.folder = self.root / 'Release'
        self.uid = self.start(self.folder)['project']
        doc = dict(schema='scorchkit.footprint/v1', project=self.uid, release='release-1',
                   policy='rules-1', components=[dict(id='web', source=SOURCE)],
                   build=dict(id=BUILD, components=['web']))
        path = self.folder / '.local/release.json'
        path.write_bytes(encode(dict(doc, **extras)))
        args = [path, '--parent', 'initial']
        preview = self.cli('footprint', 'preview', *args)
        self.rev = self.cli('footprint', 'apply', *args, '--approval', preview['approval'])['identity']

    def claim(self, data, **changes):
        return dict(dict(project=self.uid, revision=self.rev, policy='rules-1', release='release-1',
                         subject='web', source=SOURCE, build=BUILD, inventory=digest(data)), **changes)

    def prepare(self, kind, data, workspace=None, record=None, **fields):
        owner = 'owner-' + request()
        criterion = dict(kind=kind, sha256=digest(data), **fields)
        args = ['--question', 'evidence', '--allow', kind]
        for label, content in [('input', data), ('workspace', workspace), ('record', record)]:
            if content is not None:
                if label != 'input':
                    criterion[label] = digest(content)
                path = self.folder / '.local' / (CANARY + '-' + label)
                path.write_bytes(content)
                args.extend(['--' + label, str(path)])
        view = self.protected(owner, [dict(id='evidence', criterion=criterion)], limit=1)
        return owner, view, args

    def examine(self, owner, view, args, key=None, **kwargs):
        return self.bound(owner, 'examine', '--parent', view['identity'], '--request-id',
                          key or request(), *args, **kwargs)

    def one(self, kind, data, **fields):
        owner, view, args = self.prepare(kind, data, **fields)
        answer = self.examine(owner, view, args)
        check(CANARY not in json.dumps(answer) and answer['view']['remaining'] == 0, 'Scope or privacy')
        return answer['view']['questions'][0]['assessment']


class Build(Assurance):
    def sample(self):
        data, workspace = lockfile()
        statement, issuer = sign(self.claim(data))
        owner, view, args = self.prepare('build', data, encode(workspace), statement,
                                         format='cargo_lock', issuer=issuer)
        denied = subprocess.run([CLI, 'managed', 'examine', '--authority', authority(owner), '--parent',
                                view['identity'], '--request-id', request(), *args[:2], *args[4:]],
                               cwd=self.folder, env=self.env, capture_output=True, timeout=15)
        check(denied.returncode == 2 and not denied.stdout and CANARY.encode() not in denied.stderr,
              'Missing grant accepted or input disclosed')
        self.act(owner, grant(question='evidence'), 'build')
        self.act(owner, grant(question='evidence'), 'peer')
        with connected(self, 'build', '--question', 'evidence', '--allow', 'inventory_scan',
                       '--input', args[5], '--format', 'cargo_lock') as (_, tools):
            check(not {'assignment_check', 'assignment_examine'}.intersection(tools), 'Wrong check advertised')
        check(self.bound(owner, 'brief', *args)['brief']['check']['eligible'], 'Unavailable BUILD action')
        with connected(self, 'build', *args) as (client, tools):
            check('assignment_examine' in tools and 'assignment_check' not in tools, 'Wrong build tools')
            source = Path(args[5])
            source.write_bytes(data + b' ')
            check(invoke(client, 'assignment_examine')['result']['isError'], 'Changed input was accepted')
            source.write_bytes(data)
        check(self.view(owner)['remaining'] == 1, 'Changed selection spent an attempt')
        with connected(self, 'build', *args) as (client, tools):
            result = call(client, 'examine')
            row = result['view']['questions'][0]
            report = row['assessment']
            inv = report['inventory']
            check(inv['packages'] == 606 and inv['declared_fingerprints'] == 589
                  and inv['declared_versions'] == 606 and report['comparison']['matched_local'] == 17
                  and report['unresolved'] == report['comparison']['sourced_missing'] == 0
                  and report['binding'] == 'verified' and not report['content_verified']
                  and row['proof']['citation'] == report['citation'], 'Wrong classification or binding')
            check(call(client, 'examine')['replay'], 'Duplicate examination')
            verify(call(client, 'submit'), 'accepted')
        check(self.view('peer')['questions'][0]['assessment'] is None, 'Sibling evidence access')
        self.act(owner, dict(kind='revoke', target=self.auth('peer')['assignment']))
        self.cli('down')
        self.cli('up')
        brief = self.bound(owner, 'brief', *args)['brief']
        check(brief['observed'][0]['assessment'] == report and brief['next']['action'] == 'delegate_close',
              'Different observation after restart')
        audit = self.bound(owner, 'audit')['events']
        check(sum(r['operation'] == 'examine' and r['replay'] is False for r in audit) == 1
              and not self.count() and not self.history(), 'Bad history')
        text = json.dumps([result, brief, audit]) + (self.folder / '.local/activity.ndjson').read_text()
        check(all(x not in text for x in (str(self.root), CANARY, 'registry+fixture', '1.2.3')),
              'Unapproved label or path')
        print('PASS 606 packages, 589 original fields, 17 local matches, signed binding, scoped reply and restart')

    def adverse(self):
        data, workspace = lockfile(3, 0)
        def run(doc=None, raw=data, record=None, issuer=None):
            return self.one('build', raw, workspace=encode(doc) if doc else None, record=record,
                            issuer=issuer, format='cargo_lock')
        for doc, remaining in [(None, 3), (dict(workspace, source='c' * 40), 3),
                              (dict(workspace, members=workspace['members'] * 2), 3),
                              (dict(workspace, members=[dict(workspace['members'][0], version='2'),
                               dict(workspace['members'][1], source='registry+fixture'), workspace['members'][2]]), 2)]:
            r = run(doc)
            check(r['unresolved'] == remaining and r['status'] == 'open', 'Ambiguity was hidden')
        sourced = run(workspace, data + b'source="registry+fixture"\n')
        check(sourced['unresolved'] == 1 and sourced['comparison']['registry_missing'] == 1, 'Sourced exception')
        clean, _ = lockfile(0, 2)
        check(run(raw=clean)['reason'] == 'missing_provenance', 'Field presence became proof')
        for change, reason in [({'build': 'd' * 64}, 'wrong_build'), ({'inventory':'c'*64}, 'wrong_inventory'),
                               ({'source':'d'*40}, 'wrong_release')]:
            doc, issuer = sign(self.claim(clean, **change))
            r = run(raw=clean, record=doc, issuer=issuer)
            check(r['reason'] == reason and r['status'] == 'open', 'Mismatched statement accepted')
        good, issuer = sign(self.claim(clean))
        check(run(raw=clean, record=good, issuer='e'*64)['reason'] == 'unverified_issuer', 'Unpinned signer')
        check(run(raw=clean, record=good, issuer=issuer)['binding'] == 'verified', 'Signed example failed')
        absent = data.replace(b'1.2.3', b'NOASSERTION')
        altered = dict(workspace, members=[dict(v, version='NOASSERTION') for v in workspace['members']])
        doc, signer = sign(self.claim(absent))
        result = run(altered, absent, doc, signer)
        check(result['missing_versions'] == result['unresolved'] == 3 and result['status'] == 'open',
              'Placeholder treated as version')
        result = run(workspace, data + b'source=123\n')
        check(result['reason'] == 'invalid_source' and result['inventory']['packages'] == 3,
              'Lost original aggregates')
        for fmt, raw, count in FIXTURES[1:]:
            raw = raw or (self.folder / 'modules/custom/example-report/fixtures/inventory.json').read_bytes()
            result = self.one('build', raw, format=fmt)
            check(result['inventory']['packages'] == count and result['comparison']['matched_local'] == 0
                  and result['comparison']['workspace'] == 'not_applicable', 'Cross-format exception')
        print('PASS collisions, revision, version, registry, incomplete binding, issuer and three other formats')

    def limits(self):
        data, _ = lockfile(1, 0)
        owner, view, args = self.prepare('build', data, format='cargo_lock')
        path = Path(args[5])
        for raw in (b'x' * (1048576 + 1), b''):
            path.write_bytes(raw)
            self.cli('managed', 'examine', '--authority', authority(owner), '--parent', view['identity'],
                     '--request-id', request(), *args, fail=True)
        path.write_bytes(b'different')
        self.examine(owner, view, args, reason='invalid_step')
        path.write_bytes(data)
        key = request()
        result = self.examine(owner, view, args, key)
        check(self.examine(owner, view, args, key) == dict(result, replay=True), 'Retry mismatch')
        self.examine(owner, view, args, reason='attempt_limit')
        check(self.one('build', b'not an inventory', format='cargo_lock')['reason'] == 'invalid_inventory',
              'Malformed inventory promoted')
        print('PASS selection bounds, wrong bytes, retry and preserved malformed outcome')

    def conflicting(self):
        original, _ = lockfile(0, 2)
        path = self.folder / '.local/original'
        path.write_bytes(original)
        row = self.cli('observe', '--format', 'cargo_lock', path)['latest']
        release = self.folder / '.local/release.json'
        doc = json.loads(release.read_bytes())
        doc['inventory'] = dict(position=1, build=BUILD, citation=row['citation'], sha256=digest(original))
        release.write_bytes(encode(doc))
        args = [release, '--parent', self.rev]
        approved = self.cli('footprint', 'preview', *args)
        self.rev = self.cli('footprint', 'apply', *args, '--approval', approved['approval'])['identity']
        # Fill only this disposable installation's legacy inventory, using its own valid observation.
        sql = ('INSERT INTO review.events (record,checksum) SELECT record,checksum FROM '
               '(SELECT record,checksum FROM review.events ORDER BY sequence LIMIT 1) sample '
               'CROSS JOIN generate_series(1,511)')
        subprocess.run(['docker', 'compose', '--env-file', '/dev/null', '-p', 'sk' + self.uid,
                        'exec', '-T', 'db', 'psql', '-X', '-U', 'postgres', '-v', 'ON_ERROR_STOP=1',
                        '-c', sql], cwd=self.folder, env=dict(self.env, PROJECT_ID=self.uid),
                       timeout=30, check=True, capture_output=True)
        changed = original + b' '
        statement, issuer = sign(self.claim(changed))
        report = self.one('build', changed, record=statement, issuer=issuer, format='cargo_lock')
        check(report['statement'] == 'verified' and report['binding'] == 'conflicting_inventory'
              and report['status'] == 'open' and self.count() == 512, 'Conflicting release or wrong budget')
        print('PASS conflicting inventory despite valid statement and separate worker capacity')


if __name__ == '__main__':
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as folder:
        p = Build(Path(folder).resolve(), Path(sys.argv[1]).resolve(strict=True))
        try:
            p.begin()
            p.sample()
            p.adverse()
            p.limits()
            p.conflicting()
        finally:
            p.cleanup()
