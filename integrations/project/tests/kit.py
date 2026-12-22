"""Offline kit transitions in an isolated home, real previous executable and disposable volumes."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import resource
import shutil
import subprocess
import sys
import tempfile
import zipfile

from acceptance import CLI, EXAMPLE, Installation, check
from distribution import invoke

# Intercept only the selected fault in the temporary home. Use the real local Docker engine.
FAULT = """#!/usr/bin/python3 -I
from pathlib import Path
import os, sys, subprocess
home = Path.home()
real = home / 'bin/docker'
mode = (home / 'scenario').read_text()
args = sys.argv[1:]
if mode == 'diagnose' and args[0] == 'run':
    (home / 'job-started').touch()
    sys.exit(1)
if args[0] == 'inspect' and mode in ('runtime', 'database', 'unhealthy', 'wrong-mount', 'nested', 'socket'):
    lines = subprocess.check_output([real, *args], text=True).splitlines()
    database = any('_records ' in line for line in lines)
    if mode == ('database' if database else 'runtime'):
        lines[0] = 'sha256:' + '0'*64 + ' running healthy'
    elif mode == 'unhealthy' and not database:
        lines[0] = lines[0].replace('healthy', 'unhealthy')
    elif mode == 'wrong-mount' and database:
        lines = [line.replace('_records ', '_other ') for line in lines]
    elif mode == 'nested' and database:
        lines.append('/var/lib/postgresql/data/project volume unrelated true')
    elif mode == 'socket' and not database:
        lines = [line.replace('_sockets ', '_other ') for line in lines]
    print(chr(10).join(lines))
    sys.exit(0)
if mode == 'platform' and args[0] == 'version':
    print('linux/amd64')
    sys.exit(0)
if mode == 'volume' and args[:2] == ['volume', 'inspect']:
    sys.exit(1)
if mode == 'migration' and 'psql' in args:
    # Disconnect a real psql transaction before COMMIT. The database rolls it back.
    data = sys.stdin.buffer.read()
    assert data.endswith(b'COMMIT;\\n')
    result = subprocess.run([real, *args], input=data[:-8])
    if result.returncode == 0:
        (home / 'interrupted').touch()
    sys.exit(1)
if args[:2] == ['image', 'inspect'] and 'project-worker:' in args[-1]:
    if mode == 'edit':
        Path('AGENTS.md').write_text('operator edit during preflight')
    if mode == 'stale':
        print('sha256:' + '1'*64 + ' linux/arm64')
        sys.exit(0)
    if mode == 'missing' or mode == 'load' and not (home / 'loaded').exists():
        sys.exit(1)
if args[0] == 'load':
    if mode == 'missing':
        sys.exit(1)
    if mode == 'load':
        assert Path(args[-1]).name == 'worker.tar.gz'
        subprocess.run([real, *args], check=True)
        (home / 'loaded').touch()
        sys.exit(0)
os.execv(real, [str(real), *args])
"""


def digest(data):
    return hashlib.sha256(data).hexdigest()


class Kit(Installation):
    def prepare(self):
        self.home = Path(self.env['HOME'])
        (self.home / 'bin/omp').unlink()
        (self.home / 'bin/tmux').unlink()
        self.fault = self.home / 'fixture'
        self.fault.mkdir()
        docker = self.fault / 'docker'
        docker.write_text(FAULT)
        docker.chmod(0o700)
        self.env['PATH'] = str(self.home / '.local/bin') + ':' + str(self.home / 'bin') + ':/usr/bin:/bin'
        check(not any(shutil.which(t, path=self.env['PATH']) for t in ['omp', 'cargo', 'rustc', 'codex', 'claude'])
              and not any(k.endswith('_KEY') for k in self.env), 'Expected a clean profile')
        self.command = self.home / '.local/bin' / CLI
        with self.simulate('stale'):
            check('pinned release' in invoke(self.kit.parent, self.env, '--activate', fail=True)
                  and not os.path.lexists(self.command), 'Activated conflicting Docker tag')
        earlier = self.home / 'previous'
        with zipfile.ZipFile(earlier, 'w') as archive:
            archive.writestr('release.json', json.dumps(dict(version='1.2.0', platform='linux/arm64')))
        location = self.home / '.local/share' / CLI / 'releases' / ('1.2.0-' + digest(earlier.read_bytes())[:16])
        location.mkdir()
        previous = earlier.rename(location / CLI)
        self.command.symlink_to(previous)
        with self.simulate('stale'):
            check('pinned release' in invoke(self.kit.parent, self.env, '--activate', fail=True)
                  and self.command.resolve() == previous, 'Lost previous command on conflict')
        check('activated' in invoke(self.kit.parent, self.env, '--activate'), 'Clean install failed')
        with zipfile.ZipFile(self.command) as reader:
            self.release = json.loads(reader.read('release.json'))
        check(self.release['worker'] == self.release['images']['worker']['id'], 'Image identity mismatch')

    @contextmanager
    def simulate(self, mode):
        original = self.env['PATH']
        self.env['PATH'] = str(self.fault) + ':' + original
        (self.home / 'scenario').write_text(mode)
        try:
            yield
        finally:
            self.env['PATH'] = original

    def refuse(self, folder, *args, expected, executable=CLI, **options):
        result = subprocess.run([executable, *args], cwd=folder, env=self.env, capture_output=True,
                                text=True, timeout=90, **options)
        check(result.returncode == 1 and not result.stdout and expected in result.stderr,
              'Unexpected refusal ' + result.stderr[:220])

    def binaries(self, project):
        # Use the installed release's immutable IDs. Both names must reach one executable.
        fixture = (project / EXAMPLE / 'fixtures/inventory.json').read_bytes()
        for role, entry, previous, arg, data in (
            ('runtime', 'scorchkit-runtime', 'scorchkit', 'version', b''),
            ('worker', '/usr/local/bin/scorchkit-worker', 'scorchkit-defense', 'cyclone_dx', fixture),
        ):
            image = self.release['images'][role]['id']
            config = json.loads(subprocess.check_output(
                ['docker', 'image', 'inspect', '--format', '{{json .Config}}', image], env=self.env, timeout=20))
            check(config['User'] == '65534:65534' and config['Entrypoint'] == [entry], 'Unexpected entry point')
            cmd = ['docker', 'run', '--pull=never', '--rm', '-i', '--network=none', '--read-only',
                   '--cap-drop=ALL', '--security-opt=no-new-privileges', '--log-driver=none',
                   '--pids-limit=12', '--memory=160m', '--cpus=1']

            def run(*args):
                return subprocess.check_output([*cmd, *args], input=data, env=self.env, timeout=20)

            link = '/usr/local/bin/' + previous
            check(run('--entrypoint', 'readlink', image, link).decode().strip() == Path(entry).name,
                  'Missing executable link')
            output = run(image, arg)
            check(output and output == run('--entrypoint', link, image, arg), 'Compatibility command changed')
            if role == 'worker':
                result = json.loads(output)
                check(result['packages'] == 2 and result['sha256'] == digest(data), 'Unexpected fixture input')
            else:
                check(config['Cmd'] == ['serve'] and output.startswith(b'ScorchKit project '), 'Wrong service')
        check(self.run(project, 'capabilities')['worker'] == 'scorchkit-worker', 'Wrong capability identity')
        print('PASS runtime and worker entry points, compatibility links and fixture')

    def components(self, folder, state):
        items = state['components']
        check(set(items) == {'launcher', 'database', 'runtime', 'worker', 'builder'}, 'Wrong components')
        host = items['launcher']
        check(host['executable'] == CLI and host['version'] == self.release['version']
              and host['platform'] == os.uname().sysname.lower() + '/' + os.uname().machine
              and host['state'] == 'running' and host['basis'], 'Incorrect host identity')
        for name, executable in [('runtime', 'scorchkit-runtime'), ('database', 'postgres'),
                                 ('worker', 'scorchkit-worker'), ('builder', 'sh')]:
            item = items[name]
            expected = 'healthy' if name in ('runtime', 'database') else 'image_verified'
            check(item['executable'] == executable and item['role'] and item['basis']
                  and item['state'] == expected and item['platform'] == self.release['platform']
                  and item['image'] == self.release['images'][name]['id'], 'Unsupported component state')
        builder = items['builder']
        entry = subprocess.check_output(['docker', 'image', 'inspect', '--format',
                                         '{{json .Config.Entrypoint}}', builder['image']],
                                        env=self.env, timeout=20)
        check(json.loads(entry) == [builder['executable'], builder['script']], 'Builder identity mismatch')
        check(items['runtime']['version'] == state['status']['version']
              and items['database']['storage'] == 'original'
              and state['status']['project'] not in json.dumps(items)
              and str(self.home) not in json.dumps(items), 'Incorrect or private component facts')
        client = self.home / 'bin/codex'
        client.write_text('#!/bin/sh\ntouch "$HOME/client-started"\n')
        client.chmod(0o700)
        try:
            with self.simulate('diagnose'):
                detected = self.run(folder, 'doctor')
            facts = detected['enforcement']['codex']
            check(facts['installed'] and not facts['trusted_hook'] and facts['authority'] == 'rust_service'
                  and facts['live_review'] == facts['current_session'] == 'unverified'
                  and detected['components'] == items and not (self.home / 'job-started').exists()
                  and not (self.home / 'client-started').exists(), 'Doctor started work or inferred access')
        finally:
            client.unlink()
        print('PASS host, connected services, original storage, idle images and client detection')

    def guidance(self, folder):
        files = self.release['managed']
        check(all(digest((folder / path).read_bytes()) == sha for path, sha in files.items()),
              'Installed guidance differs from the sealed kit')
        guide = (folder / 'docs/architecture.md').read_text()
        roles = (folder / '.agents/roles/README.md').read_text()
        instructions = (folder / 'AGENTS.md').read_text()
        for item in self.run(folder, 'doctor')['components'].values():
            check(item['executable'].lower() in guide.lower() and item['state'] in guide,
                  'Missing installed component guidance')
        for call in ('assignment_brief', 'assignment_status'):
            check(call in instructions and call in roles, 'Missing managed starting point')
        check(all('| ' + name + ' |' in roles for name in (
            'MANAGER', 'BUILD', 'TENANT', 'SESSION', 'AUDIT', 'CONFIG', 'EVIDENCE', 'CLOSE')),
            'Missing assigned role')
        check(not (folder / '.codex/config.toml').exists() and not (folder / '.mcp.json').exists(),
              'Unexpected host registration')

    def clean(self):
        empty = self.root / 'New'
        with self.simulate('platform'):
            self.refuse(self.root, 'create', empty.name, expected='native platform')
        check(not empty.exists(), 'Project written on rejected architecture')
        self.created.append(empty)
        with self.simulate('load'):
            result = self.run(self.root, 'create', empty.name)
        state = self.run(empty, 'doctor')
        self.components(empty, state)
        self.binaries(empty)
        self.guidance(empty)
        check((self.home / 'loaded').exists() and result['kit'] == state['kit'] and result['host'] == 'cli'
              and not state['omp'] and not state['tmux'] and not (empty / 'src').exists(), 'Hidden requirement')
        context = empty / '.local/context.json'
        before = context.stat().st_ino
        for mode, expected in [('stale', 'pinned release'), ('missing', 'Docker load failed'),
                               ('runtime', 'running runtime'), ('database', 'running database'),
                               ('unhealthy', 'running runtime'), ('wrong-mount', 'running database'),
                               ('nested', 'running database'), ('socket', 'running runtime'),
                               ('volume', 'storage missing')]:
            with self.simulate(mode):
                self.refuse(empty, 'doctor', expected=expected)
        check(context.stat().st_ino == before, 'Rewrote context before preflight')
        hosts = state['enforcement']
        check(set(hosts) == {'cli', 'omp', 'codex', 'claude'} and hosts['cli']['installed']
              and all(not h['trusted_hook'] and h['authority'] == 'rust_service' for h in hosts.values())
              and all(not hosts[k]['installed'] for k in ('omp', 'codex', 'claude')), 'Unmeasured integration')
        preview = self.run(empty, 'managed', 'example')
        manager = self.run(empty, 'managed', 'example', '--approval', preview['approval'])['view']
        proof = self.run(empty, 'defense-run', 'worker_inventory', '--allow', 'worker_inventory')['result']
        check(proof['packages'] == 80 and proof['image'] == self.release['worker'], 'Worker did not run')
        self.run(empty, 'down')
        self.refuse(empty, 'doctor', expected='Project stopped')
        check(self.run(empty, 'up')['project'] == result['project'], 'Project changed')
        after = self.run(empty, 'managed', 'show', '--authority', '.local/manager.json')['view']
        check(after['head'] == manager['head'] and after['requirements'] == manager['requirements'],
              'Lost assignment')
        self.run(empty, 'down')
        print('PASS isolated verified installer, actual worker archive load, 80 packages, CLI and retained questions')

    def unsigned(self, folder):
        draft = self.root / 'incomplete'
        draft.mkdir()
        command = draft / CLI
        with zipfile.ZipFile(self.command) as source, command.open('xb') as binary:
            binary.write(b'#!/usr/bin/python3 -I\n')
            with zipfile.ZipFile(binary, 'w') as output:
                for name in source.namelist():
                    if name != 'candidate.sig':
                        output.writestr(name, source.read(name))
        command.chmod(0o700)
        self.refuse(folder, 'upgrade', executable=command, expected='Missing signed candidate')

    def upgrade_previous(self, executable):
        check(subprocess.check_output([executable, '--version'], env=self.env, text=True).strip()
              == 'scorchkit-project 1.2.0', 'Use the retained 1.2 kit')
        folder = self.root / 'Original'
        legacy = lambda *args: self.run(folder, *args, executable=executable)
        self.run(self.root, 'init', folder.name, executable=executable)
        self.created.append(folder)
        uid = legacy('up')['project']
        module = folder / 'modules/custom/private-report'
        shutil.copytree(folder / EXAMPLE, module)
        source = module / 'src/lib.rs'
        source.write_bytes(source.read_bytes() + b'\n// private sample\n')
        local = folder / 'workspace/notes/local.txt'
        local.write_text('operator-owned example')
        preferences = folder / 'config/models.toml'
        preferences.write_text('# keep preferences\n')
        original = {p: p.read_bytes() for p in (source, local, preferences, folder / 'scorchkit.toml')}
        observed = legacy('observe', EXAMPLE / 'fixtures/inventory.json', '--format', 'cyclone_dx')['latest']
        history = legacy('history')
        backup = self.root / 'inventory.json'
        sha = legacy('backup', backup)['sha256']
        check(sha == digest(backup.read_bytes()), 'Backup mismatch')
        self.refuse(folder, 'upgrade', expected='Stop this project')
        legacy('down')
        lock = folder / 'scorchkit.lock'
        saved = lock.read_bytes()
        prior = json.loads(saved)['managed']
        for name in ('build', 'audit', 'session', 'tenancy', 'close'):
            skill = f'.agents/skills/scorchkit-review-{name}/SKILL.md'
            check(prior[skill] == self.release['managed'][skill], 'Saved-opinion identity changed')
        managed = folder / 'AGENTS.md'
        old = managed.read_bytes()
        self.unsigned(folder)
        for mode, expected in [('stale', 'pinned release'), ('platform', 'native platform'),
                               ('volume', 'storage missing'), ('missing', 'Docker load failed')]:
            with self.simulate(mode):
                self.refuse(folder, 'upgrade', expected=expected)
            check(lock.read_bytes() == saved and managed.read_bytes() == old, 'Changed prior installation')
        with self.simulate('edit'):
            self.refuse(folder, 'upgrade', expected='Managed file changed')
        check(managed.read_text() == 'operator edit during preflight' and lock.read_bytes() == saved
              and not (folder / '.local/kit-transition.json').exists(), 'Overwrote edit during preflight')
        managed.write_bytes(b'local change')
        self.refuse(folder, 'upgrade', expected='Managed file changed')
        check(managed.read_bytes() == b'local change', 'Conflict erased')
        managed.write_bytes(old)

        def full():
            # A real process file limit restricts the journal write in this disposable project.
            resource.setrlimit(resource.RLIMIT_FSIZE, (2048, resource.getrlimit(resource.RLIMIT_FSIZE)[1]))
        self.refuse(folder, 'upgrade', expected='Check files', preexec_fn=full)
        check(lock.read_bytes() == saved and managed.read_bytes() == old, 'Write failure changed active files')
        ready = self.run(folder, 'preflight')
        check(ready['storage'] == 'original' and ready['version'] == '1.2.0', 'No recovery point')
        print('PASS unsigned, stale, absent, wrong platform, running project, lost volume, write limit and conflict')
        update = self.run(folder, 'upgrade')
        check(update['previous'] == '1.2.0' and update['changed'] and update['enforcement'] == ready['enforcement'],
              'Lost predecessor or host evidence')
        with self.simulate('migration'):
            self.refuse(folder, 'up', expected='Docker compose failed')
        check((self.home / 'interrupted').exists(), 'No interrupted migration')
        result = subprocess.check_output(['docker', 'compose', '--env-file', '/dev/null', '-p', 'sk' + uid,
                                          'exec', '-T', 'db', 'psql', '-XAt', '-U', 'postgres', '-c',
                                          "SELECT to_regclass('review.footprints') IS NULL"],
                                         cwd=folder, env=dict(self.env, PROJECT_ID=uid), timeout=20)
        check(result.strip() == b't', 'Partial SQL migration')
        check(self.run(folder, 'up')['project'] == uid and self.run(folder, 'history') == history,
              'Upgrade lost observations')
        self.guidance(folder)
        check(all(p.read_bytes() == data for p, data in original.items()), 'Upgrade changed operator files')
        preview = self.run(folder, 'managed', 'example')
        review = self.run(folder, 'managed', 'example', '--approval', preview['approval'])['view']
        self.run(folder, 'down')
        legacy('rollback')
        legacy('up')
        check(legacy('history') == history and history['records'][0]['citation'] == observed['citation']
              and all(p.read_bytes() == data for p, data in original.items()), 'Rollback lost records or edits')
        legacy('down')
        # Recreate the durable on-disk state after a partial set of atomic replacements.
        pending = folder / '.local/kit-transition.json'
        target = (json.dumps(self.release, sort_keys=True, separators=(',', ':')) + '\n').encode()
        marker = dict(previous=json.loads(lock.read_bytes()), target=digest(target), action='upgrade',
                      identity=digest((folder / '.local/identity.json').read_bytes()))
        pending.write_text(json.dumps(marker))
        with zipfile.ZipFile(self.command) as archive:
            selected = next(name for name, sha in self.release['managed'].items()
                            if marker['previous']['managed'][name] != sha)
            changed = folder / selected
            replacement = archive.read('template/' + selected)
        changed.write_bytes(replacement)
        self.refuse(folder, 'up', expected='Interrupted update')
        self.refuse(folder, 'rollback', expected='recorded target')
        changed.write_bytes(b'local edits')
        self.refuse(folder, 'upgrade', expected='Managed file changed')
        check(changed.read_bytes() == b'local edits', 'Lost local changes during recovery')
        changed.write_bytes(replacement)
        self.run(folder, 'upgrade')
        check(not pending.exists() and lock.read_bytes() == target, 'Incomplete file upgrade')
        self.run(folder, 'up')
        check(self.run(folder, 'managed', 'show', '--authority', '.local/manager.json')['view']['head']
              == review['head'], 'Managed review lost across downgrade and return')
        restored = self.root / 'Import'
        self.created.append(restored)
        self.run(self.root, 'create', restored.name, '--host', 'codex')
        self.run(restored, 'restore', backup, '--sha256', sha)
        check(self.run(restored, 'history')['records'] == history['records']
              and self.run(restored, 'footprint', 'show')['state'] == 'unknown', 'Foreign authority imported')
        print('PASS partial file recovery, interrupted SQL rollback, true 1.2 upgrade and rollback, re-upgrade and separate inventory import')


if __name__ == '__main__':
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        candidate = Kit(Path(tmp).resolve(), Path(sys.argv[1]).resolve(strict=True))
        try:
            candidate.prepare()
            candidate.clean()
            candidate.upgrade_previous(Path(sys.argv[2]).resolve(strict=True))
        finally:
            candidate.cleanup()
