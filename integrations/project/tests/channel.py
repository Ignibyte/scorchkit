"""Rehearse the signed npx channel through public commands in a clean temporary home."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import zipfile

from acceptance import CLI, Installation, check
from conversation import Review, interact


def fixture(site, target, key):
    """Make a compatible future version for the loopback-only test publisher."""
    target.mkdir()
    signed = json.loads((site / 'channel.json').read_bytes())
    release = json.loads(base64.b64decode(signed['payload']))
    check(release['registry'] == '127.0.0.1:54692', 'Use a local rehearsal distribution')
    parts = release['version'].split('.')
    parts[-1] = str(int(parts[-1]) + 1)
    ver = '.'.join(parts)
    release.update(version=ver, tag='v' + ver)
    for platform, data in release['platforms'].items():
        rel = Path('cli') / platform.replace('/', '-') / CLI
        cli = target / rel
        cli.parent.mkdir(parents=True)
        with zipfile.ZipFile(site / rel) as before, zipfile.ZipFile(cli, 'w') as after:
            for name in before.namelist():
                contents = before.read(name)
                if name == 'release.json':
                    manifest = json.loads(contents)
                    manifest['version'] = ver
                    contents = json.dumps(manifest).encode()
                after.writestr(name, contents)
        blob = b'#!/usr/bin/python3 -I\n' + cli.read_bytes()
        cli.write_bytes(blob)
        identity = dict(size=len(blob), sha256=hashlib.sha256(blob).hexdigest())
        data.update(identity)
        release['files'][rel.as_posix()] = identity
    body = json.dumps(release, sort_keys=True).encode()
    signature = subprocess.check_output(['/usr/bin/openssl', 'dgst', '-sha256', '-sign', key],
                                        input=body, timeout=10)
    (target / 'channel.json').write_text(json.dumps({'payload': base64.b64encode(body).decode(),
                                                    'signature': base64.b64encode(signature).decode()}))
    return ver


def trial(site, key, arch, root):
    future = root / 'next'
    newer = fixture(site, future, key)
    later = root / 'later'
    newest = fixture(future, later, key)
    app = Installation(root, root / 'unused')
    env = app.env
    home = Path(env['HOME'])
    link = home / '.local/bin' / CLI
    link.parent.mkdir(parents=True)
    for name in ('node', 'npx'):
        (home / 'bin' / name).symlink_to(Path(shutil.which(name)).resolve())
    env.update(PATH=f'{link.parent}:' + env['PATH'], npm_config_offline='true',
               npm_config_audit='false', npm_config_update_notifier='false')
    project = root / 'Plum Farm'
    flags = ('--source', str(site), '--platform', 'linux/' + arch)
    bootstrap = ('npx', '--yes', 'file:' + str(site), project.name, *flags)

    def command(*args, bad=False, cwd=root):
        r = subprocess.run(args, cwd=cwd, env=env, text=True, capture_output=True, timeout=150)
        check(r.returncode == int(bad), f'{args[0]} unexpected result {r.stderr[:220]}')
        return r.stderr if bad else r.stdout

    try:
        store = home / '.local/share/scorchkit-project/channel' / ('linux-' + arch)
        tmux = home / 'bin/tmux'
        tmux.rename(home / 'bin/hidden')
        check('tmux' in command(site / 'create.py', project.name, *flags, bad=True), 'Missing preflight')
        (home / 'bin/hidden').rename(tmux)
        link.write_text('preserve me')
        command(site / 'create.py', project.name, *flags, '--adopt', '--no-launch', bad=True)
        check(link.read_text() == 'preserve me' and not project.exists() and not list(store.iterdir()),
              'Command collision changed files')
        link.unlink()
        corrupt = root / 'damaged'
        corrupt.mkdir()
        data = json.loads((site / 'channel.json').read_bytes())
        data['signature'] = base64.b64encode(b'bad signature').decode()
        (corrupt / 'channel.json').write_text(json.dumps(data))
        check('signature' in command(site / 'create.py', project.name, '--source', corrupt,
                                     '--no-launch', bad=True), 'Missing signature verification')
        app.created.append(project)
        interact(root, env, Review(project.name, ''), launch=bootstrap, startup_seconds=170)
        check(link.is_symlink() and not (project / 'crates').exists(), 'Bad bootstrap')
        check('already exists' in command(*bootstrap, '--no-launch', bad=True), 'Overwrote existing folder')
        release = json.loads((project / 'scorchkit.lock').read_bytes())
        check(release['platform'] == 'linux/' + arch, 'Selected wrong architecture')
        check('No recorded upgrade' in command(CLI, 'rollback', cwd=project, bad=True), 'Invented predecessor')
        log = home / '.local/share/scorchkit-project/channel/events.ndjson'
        check('pull-builder' not in log.read_text(), 'Eager compiler download')
        print('PASS', arch, 'one-command native OMP, signed metadata, existing path and lazy compiler', flush=True)
        latest = app.inventory(project)
        citation = latest['latest']['citation']
        history = app.run(project, 'history')
        interact(project, env, Review(project.name, citation))
        app.modules(project, citation)
        handoff = project / 'workspace/notes/HANDOFF.md'
        handoff.write_text('Existing custom instructions\n')
        source = project / 'modules/custom/our-report/src/lib.rs'
        original = source.read_bytes()
        locked = (project / 'scorchkit.lock').read_bytes()
        cli = future / 'cli' / ('linux-' + arch) / CLI
        saved = cli.read_bytes()
        cli.write_bytes(saved + b'changed')
        check('Damaged project command' in command(CLI, 'update', '--source', future, bad=True),
              'Changed command accepted')
        cli.write_bytes(saved)
        command(CLI, 'update', '--source', future)
        command(CLI, 'update', '--source', future)
        command(CLI, 'update', '--source', site, bad=True)
        check((project / 'scorchkit.lock').read_bytes() == locked and app.run(project, 'history') == history,
              'Update silently changed active project')
        other = root / 'Second'
        app.run(root, 'init', other.name)
        check(json.loads((other / 'scorchkit.lock').read_bytes())['version'] == newer, 'Update missing')
        command(CLI, 'update', '--source', later)
        check(release['version'] in command(CLI, '--version', cwd=project), 'Reported the wrong project version')
        app.run(project, 'down')
        check(app.run(project, 'upgrade')['version'] == newest, 'Upgrade failed')
        app.run(project, 'up')
        check(app.run(project, 'history') == history, 'History changed')
        app.run(project, 'down')
        app.run(project, 'rollback')
        check((project / 'scorchkit.lock').read_bytes() == locked, 'Lost exact old template')
        app.run(project, 'up')
        damaged = store / newest / CLI
        saved = damaged.read_bytes()
        damaged.write_bytes(saved + b'changed')
        command(CLI, 'update', '--source', later, bad=True)
        check(app.run(project, 'history') == history and handoff.read_text() == 'Existing custom instructions\n'
              and source.read_bytes() == original, 'Upgrade or rollback lost user data')
        damaged.write_bytes(saved)
        # Another home with the official offline link can opt in without losing its original executable.
        original_cli = site / 'cli' / ('linux-' + arch) / CLI
        offline = store.parent.parent / 'releases' / (release['version'] + '-' +
                  hashlib.sha256(original_cli.read_bytes()).hexdigest()[:16]) / CLI
        offline.parent.mkdir(parents=True)
        shutil.copyfile(original_cli, offline)
        offline.chmod(0o700)
        link.unlink()
        store.parent.rename(store.parent.with_name('saved-channel'))
        link.symlink_to(offline)
        command(site / 'create.py', 'Adopt', *flags, '--no-launch', bad=True)
        app.created.append(root / 'Adopt')
        command(site / 'create.py', 'Adopt', *flags, '--no-launch', '--adopt')
        check(link.resolve() == store.parent / CLI and offline.read_bytes() == original_cli.read_bytes()
              and app.run(project, 'history') == history, 'Offline adoption damaged old installation')
        print('PASS signed update, damaged bytes and replay refusal, independent pins, upgrade, rollback', flush=True)
    finally:
        app.cleanup()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('site', type=Path)
    parser.add_argument('--test-key', required=True, type=Path)
    parser.add_argument('--arch', choices=('arm64', 'amd64'), required=True)
    args = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix='sk-channel-') as tmp:
        trial(args.site.resolve(strict=True), args.test_key.resolve(strict=True), args.arch, Path(tmp).resolve())
