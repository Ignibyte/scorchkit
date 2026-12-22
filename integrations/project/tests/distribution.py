"""Exercise the extracted release through the public installer and CLI, in a temporary home."""
from pathlib import Path
import argparse
import hashlib
import io
import json
import os
import shutil
import subprocess
import tempfile
import zipfile

from acceptance import CLI, Installation, check


def invoke(kit, env, *flags, fail=False):
    result = subprocess.run(['/usr/bin/python3', '-I', kit / 'install.py', *flags], cwd=kit,
                            env=env, capture_output=True, text=True, timeout=110)
    check(result.returncode == int(fail), f'Unexpected installer result {result.stderr[:240]}')
    return result.stderr if fail else result.stdout


def exercise(kit, root, arch, full):
    instance = Installation(root, root / 'unused')
    env = instance.env
    home = Path(env['HOME'])
    link = home / '.local/bin' / CLI
    link.parent.mkdir(parents=True)
    env['PATH'] = str(link.parent) + ':' + env['PATH']
    native = subprocess.check_output(['docker', 'version', '--format', '{{.Server.Os}}/{{.Server.Arch}}'],
                                     text=True, env=env, timeout=25).strip()
    platform = 'linux/' + arch if arch else native
    flags = ['--platform', platform] if arch else []
    source = kit / platform.replace('/', '-')
    require_local = invoke(kit, dict(env, DOCKER_HOST='tcp://invalid.invalid:1234'), *flags, fail=True)
    check('Unix socket' in require_local and not link.is_symlink(), 'Nonlocal Docker accepted')
    unrelated = home / 'original'
    unrelated.write_text('unrelated command')
    link.symlink_to(unrelated)
    invoke(kit, env, *flags, '--activate', fail=True)
    check(link.resolve() == unrelated and link.read_text() == 'unrelated command', 'Unrelated link changed')
    link.unlink()
    link.write_text('operator executable')
    invoke(kit, env, *flags, '--activate', fail=True)
    check(link.read_text() == 'operator executable', 'Operator executable overwritten')
    link.unlink()

    damaged = root / 'damaged kit'
    damaged.mkdir()
    shutil.copyfile(kit / 'install.py', damaged / 'install.py')
    bad = damaged / source.name
    bad.mkdir()
    for name in (CLI, 'LICENSE', 'README.md', 'SHA256SUMS'):
        shutil.copyfile(source / name, bad / name)
    (bad / 'builder.tar.gz').write_text('damaged')
    check('Checksum mismatch' in invoke(damaged, env, *flags, fail=True), 'Corrupt payload accepted')
    check(not os.path.lexists(link), 'Activated partial install')
    (bad / 'builder.tar.gz').unlink()
    (bad / 'builder.tar.gz').symlink_to(source / 'builder.tar.gz')
    invoke(damaged, env, *flags, fail=True)
    check(not os.path.lexists(link), 'Installed a linked payload')
    out = invoke(kit, env, *flags)
    check(platform + ' activated' in out and link.is_symlink(), 'Wrong platform selected')
    selected = link.resolve(strict=True)
    with zipfile.ZipFile(selected) as archive:
        release = json.loads(archive.read('release.json'))
    check(release['platform'] == platform and set(release['images']) == {'runtime', 'database', 'builder', 'worker'}
          and release['images']['worker']['id'] == release['worker'], 'Incomplete image set')
    check('already active' in invoke(kit, env, *flags) and link.resolve() == selected, 'Not idempotent')
    installed = selected.parent / 'README.md'
    original = installed.read_bytes()
    installed.write_bytes(b'changed')
    check('Checksum mismatch' in invoke(kit, env, *flags, '--activate', fail=True)
          and installed.read_bytes() == b'changed' and link.resolve() == selected, 'Damaged install replaced')
    installed.write_bytes(original)

    other = 'linux/amd64' if native == 'linux/arm64' else 'linux/arm64'
    for previous_platform in (other, native):
        prior = io.BytesIO()
        with zipfile.ZipFile(prior, 'w') as archive:
            archive.writestr('release.json', json.dumps({'version': '1.2.0', 'platform': previous_platform}))
        earlier = prior.getvalue()
        name = '1.2.0-' + hashlib.sha256(earlier).hexdigest()[:16]
        previous = selected.parent.parent / name / CLI
        previous.parent.mkdir()
        previous.write_bytes(earlier)
        link.unlink()
        link.symlink_to(previous)
        check('staged' in invoke(kit, env, *flags) and link.resolve() == previous, 'Unexpected activation')
        if previous_platform != native:
            for extra in ([], ['--platform', platform]):
                check('previous architecture' in invoke(kit, env, *extra, '--activate', fail=True)
                      and link.resolve() == previous, 'Architecture change')
        else:
            invoke(kit, env, '--platform', platform, '--activate')
            check(link.resolve() == selected, 'Failed native activation')
        check(previous.read_bytes() == earlier, 'Lost previous release')
    events = [json.loads(line) for line in (home / '.local/share' / CLI / 'install.ndjson').read_text().splitlines()]
    check({'failed', 'requested', 'activated', 'already active', 'staged'} == {e['state'] for e in events},
          'Missing install audit outcomes')
    print('PASS', platform, 'installer, corruption, links, idempotence, managed activation', flush=True)

    # Running from the installed copy must work without the distributor on PATH.
    instance.kit = selected.parent
    try:
        if full:
            instance.test()
        else:
            folder = root / 'Package Smoke'
            instance.start(folder)
            item = instance.inventory(folder)
            instance.modules(folder, item['latest']['citation'])
    finally:
        instance.cleanup()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('kit', type=Path)
    parser.add_argument('--arch', choices=['amd64', 'arm64'])
    parser.add_argument('--full', action='store_true')
    args = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix='sk-distribution-') as folder:
        exercise(args.kit.resolve(strict=True), Path(folder).resolve(), args.arch, args.full)
    print('PASS distribution and disposable storage cleanup')
