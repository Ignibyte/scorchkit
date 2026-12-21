"""Run the shipped commands, real Compose services, tmux and ordinary OMP in a disposable home."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

from conversation import Review, interact

CLI = 'scorchkit-project'
EXAMPLE = Path('modules/custom/example-report')
GUIDE = Path('.agents/skills/scorchkit-model-setup')
ORIGINAL_MODELS = (b'# Preferred operator choices. The active account and model come from native OMP.\n'
                   b'manager = "DeepSeek"\nalternate_reviewer = "Muse"\n')
ORIGINAL_LAYOUT = 'f32450148bcbed08a5c02cecbc0ba6269aa4fac2adc55b2c80f1eb8c0860b8b2'


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def isolated(root, kit):
    host = os.environ.get('DOCKER_HOST') or subprocess.check_output(
        ['docker', 'context', 'inspect', '--format', '{{.Endpoints.docker.Host}}'], text=True).strip()
    check(host.startswith('unix:///'), 'Use a local Docker context')
    home = root / 'home'
    binaries = home / 'bin'
    binaries.mkdir(parents=True)
    for tool in ('docker', 'tmux', 'omp'):
        path = os.environ['OMP_BIN'] if tool == 'omp' else shutil.which(tool)
        (binaries / tool).symlink_to(Path(path).resolve(strict=True))
    plugin = Path(os.environ.get('DOCKER_CONFIG', Path.home() / '.docker')) / 'cli-plugins/docker-compose'
    if plugin.is_file():
        target = home / '.docker/cli-plugins'
        target.mkdir(parents=True)
        (target / plugin.name).symlink_to(plugin.resolve())
    env = dict(HOME=str(home), LANG='en_US.UTF-8', PATH=f'{kit}:{binaries}:/usr/bin:/bin',
               DOCKER_HOST=host, TMPDIR=str(root))
    check(not any(shutil.which(x, path=env['PATH']) for x in ('rustc', 'cargo')), 'Host Rust visible')
    return env


class Installation:
    def __init__(self, root, kit):
        self.root = root
        self.kit = kit
        self.env = isolated(root, kit)
        self.created = []

    def run(self, cwd, *args, fail=False, executable=CLI):
        run = subprocess.run([executable, *args], env=self.env, cwd=cwd, timeout=370,
                             text=True, capture_output=True)
        check(run.returncode == (1 if fail else 0), f'Unexpected {args[0]} result. {run.stderr[:350]}')
        return None if fail else json.loads(run.stdout)

    def start(self, folder):
        folder.parent.mkdir(exist_ok=True)
        self.run(folder.parent, 'init', folder.name)
        self.created.append(folder)
        self.run(folder.parent, 'init', folder.name, fail=True)
        check(not (folder / 'crates').exists() and not (folder / 'src').exists(), 'Unexpected sources')
        check((folder / GUIDE / 'SKILL.md').is_file() and
              (folder / GUIDE / 'references/blackfrost.md').is_file(), 'Missing provider setup guide')
        check(not (folder / '.omp/models.yml').exists(), 'Unexpected project account')
        self.run(folder, 'status', fail=True)
        status = self.run(folder, 'up')
        check(status['records'] == 0 and self.run(folder, 'doctor')['tmux'], 'Expected clean launch')
        return status

    def cleanup(self):
        for folder in self.created:
            identity = folder / '.local/identity.json'
            if not identity.exists():
                continue
            uid = json.loads(identity.read_bytes())['uid']
            check(re.fullmatch('[0-9a-f]{32}', uid), 'Invalid test identity')
            subprocess.run(['docker', 'compose', '--env-file', '/dev/null', '-p', 'sk' + uid,
                            '-f', 'compose.yaml', 'down', '--volumes', '--timeout', '10'], cwd=folder,
                           env=dict(self.env, PROJECT_ID=uid), check=True, timeout=45,
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

    def inventory(self, folder):
        data = folder / 'example.json'
        samples = [('cargo_lock', 'version = 4\n[[package]]\nname = "example"\nversion = "1"\n'),
                   ('npm_lock', '{"lockfileVersion":3,"packages":{"":{},"node_modules/a":{"version":"1"}}}'),
                   ('spdx', '{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT",'
                            '"packages":[{"SPDXID":"SPDXRef-A","name":"example"}]}')]
        for kind, sample in samples:
            data.write_text(sample)
            result = self.run(folder, 'observe', '--format', kind, data)
            check(result['latest']['packages'] == 1, kind)
        cmd = ('observe', '--format', 'cyclone_dx')
        self.run(folder, *cmd, data, fail=True)
        data.write_bytes(b' ' * ((1 << 20) + 1))
        self.run(folder, *cmd, data, fail=True)
        data.unlink()
        fixture = EXAMPLE / 'fixtures/inventory.json'
        data.symlink_to(fixture)
        self.run(folder, *cmd, data, fail=True)
        data.unlink()
        self.run(folder, *cmd, fixture, '--source', 'not-a-commit', fail=True)
        latest = self.run(folder, *cmd, fixture, '--source', 'a' * 40, '--build', 'b' * 40)
        check(latest['records'] == 4 and latest['latest']['packages'] == 2, 'Wrong observation')
        return latest

    def modules(self, folder, citation):
        custom = folder / EXAMPLE.parent / 'our-report'
        shutil.copytree(folder / EXAMPLE, custom)
        source = custom / 'src/lib.rs'
        expected = custom / 'tests/expected.txt'
        for path in (source, expected):
            path.write_text(path.read_text().replace('Inventory contains', 'Our report counts'))
        test = ('test-report', 'our-report')
        example = self.run(folder, 'test-report', 'example-report')
        changed = self.run(folder, *test)
        check(changed['module_sha256'] != example['module_sha256'], 'Report did not rebuild')
        out = self.run(folder, 'report', 'our-report')
        check((folder / out['export']).read_text() ==
              expected.read_text() + '\nInventory citation ' + citation + '\n', 'Wrong report')
        original = source.read_bytes()
        wanted = expected.read_bytes()
        source.write_text('fn summary(_: u32) -> String { "a".repeat(4096) }\nscorchkit_report_sdk::report!(summary);\n')
        expected.write_bytes(b'a' * 4096 + b'\n')
        check(len(self.run(folder, *test)['report']) == 4096, 'Maximum report size')
        source.write_bytes(original)
        expected.write_bytes(wanted)
        contract = custom / 'module.toml'
        old = contract.read_bytes()
        contract.write_bytes(old.replace(b'/v1', b'/v2'))
        self.run(folder, *test, fail=True)
        contract.write_bytes(old)
        src = source.read_bytes()
        source.write_text('fn summary(_: u32) -> String { loop {} }\nscorchkit_report_sdk::report!(summary);\n')
        self.run(folder, *test, fail=True)
        source.write_bytes(src)
        print('PASS Docker compilation, changed output, ABI rejection and execution limit', flush=True)

    def restore(self, folder, dest, history):
        snapshot = folder / '.local/snapshot.json'
        digest = self.run(folder, 'backup', snapshot)['sha256']
        self.run(folder, 'backup', snapshot, fail=True)
        self.run(dest, 'restore', snapshot, '--sha256', '0' * 64, fail=True)
        damaged = self.root / 'damaged.json'
        data = json.loads(snapshot.read_bytes())
        malformed = dict(data)
        del malformed['project']
        damaged.write_text(json.dumps(malformed))
        self.run(dest, 'restore', damaged, '--sha256', hashlib.sha256(damaged.read_bytes()).hexdigest(),
                 fail=True)
        data['records'][-1]['packages'] += 1
        damaged.write_text(json.dumps(data))
        self.run(dest, 'restore', damaged, '--sha256', hashlib.sha256(damaged.read_bytes()).hexdigest(),
                 fail=True)
        check(self.run(dest, 'status')['records'] == 0, 'Partial restore')
        self.run(dest, 'restore', snapshot, '--sha256', digest)
        self.run(dest, 'restore', snapshot, '--sha256', digest, fail=True)
        check(self.run(dest, 'history')['records'] == history['records'], 'Lost or mixed records')
        print('PASS checksum, damaged last record, empty destination and full restore', flush=True)

    def upgrade(self, folder):
        # Package an earlier compatible template with the same runtime as a release fixture.
        sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
        from package import build_cli
        old = self.root / 'previous'
        old.mkdir()
        with zipfile.ZipFile(self.kit / CLI) as release:
            metadata = json.loads(release.read('release.json'))
            neutral = release.read('template/config/models.toml')
        layout = '\n'.join(sorted(metadata['managed'])).encode()
        check(hashlib.sha256(layout).hexdigest() == ORIGINAL_LAYOUT, 'Incompatible 1.0 layout')
        build_cli(old, metadata['images'], '1.0.0')
        paths = [folder / item for item in ('scorchkit.toml', 'config/local.toml', 'workspace/notes/HANDOFF.md',
                 '.agents/skills/mine/SKILL.md', 'modules/custom/our-report/src/lib.rs')]
        for path in paths[1:-1]:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('operator data\n')
        preferences = folder / 'config/models.toml'
        preferences.write_text('# My local model notes\n')
        paths.append(preferences)
        before = [p.read_bytes() for p in paths]
        self.run(folder, 'down')
        self.run(folder, 'status', fail=True)
        self.run(folder, 'rollback', executable=old / CLI)
        self.run(folder, 'up', fail=True)
        lock = folder / 'scorchkit.lock'
        previous = json.loads(lock.read_bytes())
        arm = metadata['platform'] == 'linux/arm64'
        if arm:
            previous['platform'] = 'linux/amd64'
        else:
            # A missing platform always identifies a legacy ARM64 lock.
            previous.pop('platform')
        wrong = json.dumps(previous).encode()
        lock.write_bytes(wrong)
        self.run(folder, 'upgrade', fail=True)
        check(lock.read_bytes() == wrong and [p.read_bytes() for p in paths] == before,
              'Cross-platform upgrade changed the project')
        if arm:
            previous.pop('platform')
        else:
            previous['platform'] = metadata['platform']
        lock.write_text(json.dumps(previous))
        # Simulate the 1.0 file layout in this disposable project.
        guide = folder / GUIDE
        shutil.rmtree(guide)
        preferences.write_bytes(ORIGINAL_MODELS)
        managed = folder / 'AGENTS.md'
        original = managed.read_bytes()
        managed.write_bytes(b'operator changed managed data')
        self.run(folder, 'upgrade', fail=True)
        check(managed.read_bytes() == b'operator changed managed data', 'Managed edit lost')
        managed.write_bytes(original)
        guide.write_text('local file at the skill path')
        previous = (folder / 'scorchkit.lock').read_bytes()
        self.run(folder, 'upgrade', fail=True)
        check((folder / 'scorchkit.lock').read_bytes() == previous and preferences.read_bytes() == ORIGINAL_MODELS
              and guide.read_text() == 'local file at the skill path', 'Upgrade conflict lost data')
        guide.unlink()
        check(self.run(folder, 'upgrade')['changed'], 'Upgrade not applied')
        check(preferences.read_bytes() == neutral and neutral != ORIGINAL_MODELS, 'Stock preferences retained')
        preferences.write_bytes(before[-1])
        check((guide / 'SKILL.md').is_file() and (guide / 'references/blackfrost.md').is_file(),
              'Upgrade did not add the guide')
        custom = guide / 'SKILL.md'
        custom.write_text(custom.read_text() + '\nLocal setup note.\n')
        saved = custom.read_bytes()
        self.run(folder, 'rollback', executable=old / CLI)
        self.run(folder, 'upgrade')
        check(custom.read_bytes() == saved, 'Existing setup skill replaced')
        self.run(folder, 'rollback', executable=old / CLI)
        config = folder / 'config'
        config.rename(folder / 'saved-config')
        self.run(folder, 'upgrade')
        check(not config.exists(), 'Recreated removed preferences')
        (folder / 'saved-config').rename(config)
        check(not self.run(folder, 'upgrade')['changed'], 'Upgrade not idempotent')
        check([p.read_bytes() for p in paths] == before, 'Operator data changed')
        identity = folder / '.local/identity.json'
        saved = identity.read_bytes()
        identity.unlink()
        try:
            self.run(folder, 'up', fail=True)
            check(not identity.exists(), 'Replaced lost project identity')
        finally:
            identity.write_bytes(saved)
        marker = folder / '.scorchkit/storage.json'
        previous = marker.read_bytes()
        marker.write_text('{}')
        self.run(folder, 'up', fail=True)
        marker.write_bytes(previous)
        check(self.run(folder, 'up')['records'] == 4, 'History lost across restart')
        print('PASS restart, compatible rollback, upgrade, preserved edits and conflicts', flush=True)

    def test(self):
        first = self.root / 'a/Review Project'
        second = self.root / 'b/Review Project'
        outside = self.root / 'unrelated'
        outside.mkdir()
        a = self.start(first)
        b = self.start(second)
        check(a['project'] != b['project'], 'Shared project identity')
        latest = self.inventory(first)
        citation = latest['latest']['citation']
        history = self.run(first, 'history')
        print('PASS new home, same names, no core or host Rust, four inventory formats', flush=True)
        for provider, model in [('review-test', 'rehearsal'), ('second-test', 'alternate')]:
            for pair in [('BUILD', 'AUDIT'), ('SESSION', 'TENANT'), ('CLOSE', 'REPORT')]:
                interact(first, self.env, Review(first.name, citation, pair, provider, model))
        interact(second, self.env, Review(second.name, ''))
        interact(outside, self.env, Review(None, citation))
        self.modules(first, citation)
        self.restore(first, second, history)
        self.upgrade(first)
        check(self.run(first, 'history') == history, 'Original evidence changed')
        interact(first, self.env, Review(first.name, citation))
        events = [json.loads(x) for x in (first / '.local/activity.ndjson').read_text().splitlines()]
        check({'failed', 'requested', 'complete'} == {x['state'] for x in events}, 'Missing events')


if __name__ == '__main__':
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix='sk-project-') as tmp:
        installation = Installation(Path(tmp).resolve(), Path(sys.argv[1]).resolve(strict=True))
        try:
            installation.test()
        finally:
            installation.cleanup()
    print('PASS project acceptance and disposable storage cleanup')
