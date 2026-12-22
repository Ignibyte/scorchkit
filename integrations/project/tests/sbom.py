"""Installed-kit exercise of local document profiles, private output and two approved builds."""
import base64
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from build import (Assurance, BUILD, CANARY, CLI, SOURCE, call, check, connected,
                   digest, encode, grant, lockfile, request)
from managed import authority
from capabilities import invoke


def component(name, version='1'):
    return {'type': 'library', 'name': name, 'version': version, 'bom-ref': name}


def cdx(*items):
    return dict(bomFormat='CycloneDX', specVersion='1.6', version=1, components=items)


def spdx():
    return dict(spdxVersion='SPDX-2.3', SPDXID='SPDXRef-DOCUMENT', dataLicense='CC0-1.0',
                name=CANARY, documentNamespace='https://example.invalid/test',
                creationInfo=dict(created='2026-01-01T00:00:00Z', creators=['Tool: demo']),
                packages=[dict(SPDXID='SPDXRef-demo', name=CANARY, versionInfo='1',
                               filesAnalyzed=False, downloadLocation='NOASSERTION')])


class Documents(Assurance):
    def generation(self):
        data, _ = lockfile(1, 1)
        owner, view, args = self.prepare('sbom', data, profile='cargo_cdx')
        self.act(owner, grant(question='evidence'), 'builder')
        check(self.bound(owner, 'brief', *args)['brief']['check']['eligible'], 'Missing check')
        key = request()
        result = self.examine('builder', view, [*args, '--save-sbom'], key)
        report = result['view']['questions'][0]['assessment']
        check(report['reason'] == 'generated' and report['packages'] == report['source_packages'] == 2
              and report['generator'] == 'scorchkit-cargo/1' and report['validated'], 'Bad generation')
        path = self.folder / '.local' / (report['output'] + '.cdx.json')
        raw = path.read_bytes()
        doc = json.loads(raw)
        check(digest(raw) == report['output'] == result['saved'] and not path.stat().st_mode & 0o077
              and doc['metadata']['properties'][0]['value'] == digest(data)
              and [r['name'] for r in doc['components']] == ['lib0', CANARY + '0'], 'Private artifact')
        path.unlink()  # Simulate losing the local copy after the service committed.
        self.act(owner, dict(kind='pause'))
        self.examine('builder', view, [*args, '--save-sbom'], key, reason='paused')
        check(not path.exists(), 'Recovered while paused')
        self.act(owner, dict(kind='resume'))
        retry = self.examine('builder', view, [*args, '--save-sbom'], key)
        check(retry['replay'] and retry['saved'] == digest(raw) and path.read_bytes() == raw, 'Export recovery')
        audit = self.bound(owner, 'audit')['events']
        check(len([r for r in audit if r['operation'] == 'examine' and r['replay'] is False
                   and r['observation']['sha256'] == digest(raw)]) == 1, 'Missing generation audit')
        owner, view, args = self.prepare('sbom', data, profile='cargo_cdx')
        with connected(self, owner, *args) as (client, names):
            check('assignment_examine' in names, 'Missing MCP selection')
            response = call(client, 'examine')
            check('document' not in response and 'saved' not in response, 'Private document in MCP')
            second = response['view']['questions'][0]['assessment']
            check(second['normalized'] == report['normalized'] and second['output'] == report['output'],
                  'Unstable generation')
        self.cli('down')
        self.cli('up')
        brief = self.bound(owner, 'brief')['brief']
        check(brief['observed'][0]['assessment'] == second and CANARY not in json.dumps([brief, response, audit])
              and CANARY not in (self.folder / '.local/activity.ndjson').read_text(), 'Retention or privacy')
        check(self.one('sbom', raw, profile='cyclone_dx')['normalized'] == second['normalized'],
              'Inconsistent document')
        print('PASS published schema, private CLI generation, MCP digest parity, bounded replay and restart')

    def profiles(self):
        a, b = component(CANARY), component('two')
        valid = cdx(a, b)
        def read(doc, profile='cyclone_dx'):
            return self.one('sbom', encode(doc), profile=profile)
        for doc, why in [
            (dict(valid, version=0), 'schema_invalid'),
            (dict(valid, specVersion='1.5'), 'validator_unavailable'),
            (dict(valid, externalReferences=[dict(type='other', url='https://example.invalid')]), 'unsupported_shape'),
            (cdx(a, dict(b, **{'bom-ref': CANARY})), 'invalid_reference'),
            (cdx(a, dict(b, name=CANARY)), 'ambiguous_identity'),
            (cdx(a, dict(b, version='NONE')), 'missing_field'),
        ]:
            row = read(doc)
            check(row['reason'] == why and row['status'] == 'open' and not row['validated']
                  and row['packages'] == 2, f'Invalid profile {why} got {row}')
        doc = spdx()
        check(read(doc, 'spdx_packages')['validated'], 'SPDX package profile unavailable')
        missing = dict(doc)
        del missing['dataLicense']
        for bad, profile, reason, packages in [
            (missing, 'spdx_packages', 'invalid_document', 1),
            (dict(doc, packages=doc['packages'] * 2), 'spdx_packages', 'uncountable', None),
            (dict(doc, spdxVersion='SPDX-2.2'), 'spdx_packages', 'validator_unavailable', 1),
            (doc, 'spdx_full', 'validator_unavailable', 1)
        ]:
            row = read(bad, profile)
            check(row['status'] == 'open' and row['reason'] == reason and row['packages'] == packages,
                  'Unsupported validator passed')
        for profile, data, why in [('spdx_full', encode(doc), 'validator_unavailable'),
                                   ('syft', lockfile(1, 0)[0], 'syft_1_50_0_unavailable')]:
            owner, view, args = self.prepare('sbom', data, profile=profile)
            info = self.bound(owner, 'brief', *args)['brief']['check']
            check(info['profile'] == profile and not info['installed'] and not info['eligible']
                  and info['unavailable'] == why and info['may_record_gap'], 'Missing profile overclaim')
            report = self.examine(owner, view, args)['view']['questions'][0]['assessment']
            check(report['status'] == 'open' and report['reason'] == why, 'Silent substitution')
        check(self.one('sbom', b'PK\x03\x04../archive', profile='cargo_cdx')['reason'] == 'invalid_lockfile',
              'Archive accepted')
        print('PASS CDX and SPDX counts, profile errors, unresolved tools, external references and archive refusal')

    def boundaries(self):
        data = encode(cdx(component(CANARY)))
        owner, view, args = self.prepare('sbom', data, profile='cyclone_dx')
        key = request()
        with connected(self, owner, *args) as (client, names):
            check('assignment_examine' in names, 'No initial selection')
            Path(args[5]).chmod(0o700)
            check(invoke(client, 'assignment_examine')['result']['isError'], 'Permission change ignored')
        for item in ('executable', 'large', 'missing'):
            path = Path(args[5])
            if item == 'executable':
                path.chmod(0o700)
            elif item == 'large':
                path.chmod(0o600)
                path.write_bytes(b'x' * (2 ** 20 + 1))
            else:
                path.unlink()
            proc = subprocess.run([CLI, 'managed', 'examine', '--authority', authority(owner), '--parent',
                                   view['identity'], '--request-id', key, *args], capture_output=True,
                                  timeout=20, cwd=self.folder, env=self.env)
            check(proc.returncode != 0 and not proc.stdout and CANARY.encode() not in proc.stderr, item)
        op = dict(kind='examine', selected=dict(operation='sbom', parent=view['identity'], question='evidence',
                  input=base64.b64encode(data + b' ').decode()))
        self.direct(self.auth(owner), op, reason='invalid_step')
        check(self.view(owner)['remaining'] == 1, 'Bad input consumed a new measurement')
        print('PASS rejected executable, oversized, absent and unpinned selection')

    def compare(self):
        prior = self.rev
        next_build = 'c' * 64
        path = self.folder / '.local/release.json'
        doc = dict(json.loads(path.read_bytes()), release='release-2',
                   build=dict(id=next_build, components=['web']))
        path.write_bytes(encode(doc))
        args = [path, '--parent', prior]
        approved = self.cli('footprint', 'preview', *args)['approval']
        self.rev = self.cli('footprint', 'apply', *args, '--approval', approved)['identity']
        a, b = component(CANARY), component('two')
        base = encode(cdx(a, b))
        def compare(doc, previous=prior):
            return self.one('sbom', encode(doc), profile='cyclone_dx', workspace=base, previous=previous)
        report = compare(cdx(b, a))
        check(report['normalized'] == report['baseline']['normalized'] and not any(report['changes'].values()),
              'Order drift')
        changed = cdx(component('new'), dict(a, version='2', hashes=[dict(alg='SHA-256', content='e' * 64)]))
        report = compare(changed)
        check(report['status'] == 'established' and report['baseline']['build'] == BUILD
              and report['build'] == next_build and report['scope'] == 'declared_builds'
              and report['changes'] == dict(added=1, changed=1, removed=1, versions=1, fingerprints=1),
              'Change in wrong scope')
        check(compare(changed, self.rev)['reason'] == 'unknown_baseline', 'Invalid baseline')
        raw = self.folder / '.local/approved.json'
        raw.write_bytes(base)
        row = self.cli('observe', '--format', 'cyclone_dx', raw)['latest']
        doc['inventory'] = dict(position=1, citation=row['citation'], sha256='f' * 64)
        path.write_bytes(encode(doc))
        args = [path, '--parent', self.rev]
        approved = self.cli('footprint', 'preview', *args)['approval']
        self.rev = self.cli('footprint', 'apply', *args, '--approval', approved)['identity']
        check(compare(changed)['reason'] == 'conflicting_inventory', 'Unlinked contradiction ignored')
        print('PASS reorder, version, fingerprint, addition, removal and distinct prior-build selection')


if __name__ == '__main__':
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        project = Documents(Path(tmp).resolve(), Path(sys.argv[1]).resolve(strict=True))
        try:
            project.begin()
            project.generation()
            project.boundaries()
            project.profiles()
            project.compare()
        finally:
            project.cleanup()
