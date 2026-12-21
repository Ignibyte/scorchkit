"""Verify, stage and promote a signed project release. Run from the trusted maintainer checkout."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

import create
from registry import file_info

REMOTE = 'git@github.com:' + create.REPO + '.git'
SITE = {'README.md', 'package.json', 'LICENSE', 'publisher.pem', 'create.py', 'registry.py',
        '.github/workflows/images.yml', 'cli/linux-arm64/scorchkit-project', 'cli/linux-amd64/scorchkit-project'}


def run(*cmd, cwd=None, timeout=120, output=False):
    env = dict(os.environ, GIT_TERMINAL_PROMPT='0', GH_PROMPT_DISABLED='1')
    result = subprocess.run(cmd, cwd=cwd, timeout=timeout, check=True, env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE if output else None, text=True)
    if output:
        return result.stdout.strip()


def gh(*args, output=False):
    return run('gh', *args, '--repo', create.REPO, output=output, timeout=1800)


def inspect_folder(folder, expected):
    files = {}
    for p in folder.rglob('*'):
        create.check(not p.is_symlink(), 'No links in published artifacts')
        if not p.is_dir():
            files[p.relative_to(folder).as_posix()] = file_info(p)
    create.check(files == expected, 'Unexpected file, size or hash in ' + folder.name)


def verify(candidate, public_key, lab):
    site = candidate / 'site'
    assets = candidate / 'assets'
    create.PUBLIC_KEY = create.read(public_key, 8192)
    if lab:
        create.REGISTRY = '127.0.0.1:54692'
    data = create.verify(create.read(site / 'channel.json', 131072))
    create.check(create.read(site / 'publisher.pem') == create.PUBLIC_KEY, 'Wrong publisher key')
    create.check(set(data['files']) == SITE, 'Unexpected public repository contents')
    envelope = file_info(site / 'channel.json')
    inspect_folder(site, dict(data['files'], **{'channel.json': envelope}))
    expected = {'bootstrap.spdx.json', 'scorchkit-project-' + data['version'] + '.tar.gz'}
    for platform in create.PLATFORMS:
        arch = platform.replace('/', '-')
        expected.add('kit-' + arch + '.spdx.json')
        cli = site / 'cli' / arch / create.COMMAND
        meta = create.cli_metadata(cli, data, platform)
        for key, image in create.IMAGES.items():
            expected.add(image + '-' + arch + '.spdx.json')
            filename = key + '-' + arch + '.tar.gz'
            create.check(data['assets'][filename]['sha256'] == meta['images'][key]['checksum'], 'Wrong image')
            expected.add(filename)
    create.check(set(data['assets']) == expected, 'Unexpected release assets')
    inspect_folder(assets, dict(data['assets'], **{'channel.json': envelope}))
    print('Verified signature, launcher, workflow, CLI, images, offline archive and inventories', flush=True)
    return data


def git(folder, *args, output=False):
    return run('git', '-C', folder, *args, output=output)


def tree(folder, ref, site):
    names = set(git(folder, 'ls-tree', '-r', '--name-only', ref, output=True).splitlines())
    create.check(names == SITE | {'channel.json'}, 'Unexpected published tree')
    for name in names:
        blob = git(folder, 'rev-parse', ref + ':' + name, output=True)
        expected = git(folder, 'hash-object', site / name, output=True)
        create.check(blob == expected, 'Git readback mismatch: ' + name)
    create.check(git(folder, 'ls-tree', ref, 'create.py', output=True).startswith('100755 '), 'Launcher mode lost')


def stage_git(folder, site, tag, lab):
    git(folder, 'init', '--quiet', '-b', 'main')
    if not lab:
        git(folder, 'remote', 'add', 'origin', REMOTE)
        refs = git(folder, 'ls-remote', 'origin', output=True)
        if 'refs/tags/' + tag in refs.split():
            git(folder, 'fetch', '--quiet', 'origin', 'refs/tags/' + tag)
            tree(folder, 'FETCH_HEAD', site)
            return
        if 'refs/heads/main' in refs.split():
            git(folder, 'fetch', '--quiet', 'origin', 'main')
            git(folder, 'checkout', '-q', '-B', 'main', 'FETCH_HEAD')
            old = create.verify(create.read(folder / 'channel.json', 131072))
            create.check(create.version(tag[1:]) > create.version(old['version']), 'Release must increase')
            create.check((folder / 'publisher.pem').read_bytes() == create.PUBLIC_KEY, 'Publisher changed')
    for name in SITE | {'channel.json'}:
        dest = folder / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        create.check(not dest.is_symlink() and dest.parent.resolve() == dest.parent, 'Unexpected Git link')
        shutil.copyfile(site / name, dest)
        dest.chmod(0o755 if name == 'create.py' else 0o644)
    git(folder, 'add', '--', *sorted(SITE), 'channel.json')
    git(folder, '-c', 'user.name=ScorchKit Releases', '-c', 'user.email=scorchkit@users.noreply.github.com',
        'commit', '--quiet', '-m', 'Release ScorchKit Project ' + tag)
    tree(folder, 'HEAD', site)
    git(folder, 'tag', tag)
    if not lab:
        git(folder, 'push', 'origin', 'refs/tags/' + tag)


def readback(folder, candidate, data, lab):
    site = candidate / 'site'
    tag = data['tag']
    if lab:
        tree(folder, tag, site)
        return
    git(folder, 'init', '-q')
    git(folder, 'fetch', '--quiet', REMOTE, 'refs/tags/' + tag)
    tree(folder, 'FETCH_HEAD', site)
    release = json.loads(gh('release', 'view', tag, '--json', 'tagName,isDraft,isImmutable,assets', output=True))
    expected = dict(data['assets'], **{'channel.json': file_info(site / 'channel.json')})
    create.check(release['tagName'] == tag and len(release['assets']) == len(expected), 'Incomplete release')
    for item in release['assets']:
        info = expected[item['name']]
        create.check(item['size'] == info['size'] and item['digest'] == 'sha256:' + info['sha256'],
                     'Unexpected uploaded asset identity')
    with tempfile.TemporaryDirectory() as tmp:
        gh('release', 'download', tag, '-D', tmp)
        inspect_folder(Path(tmp), expected)
    print('Git tree and every release asset verified by readback', flush=True)
    return release


def promotion_head(folder, data):
    """Recheck tag and ancestry after slow asset reads, before locking a release."""
    tag = 'refs/tags/' + data['tag']
    commit = git(folder, 'rev-parse', 'FETCH_HEAD^{commit}', output=True)
    refs = {line.split()[1]: line.split()[0] for line in
            git(folder, 'ls-remote', REMOTE, tag, 'refs/heads/main', output=True).splitlines()}
    create.check(refs.get(tag) == commit, 'Distribution tag moved')
    main = refs.get('refs/heads/main')
    if main and main != commit:
        git(folder, 'fetch', '--quiet', REMOTE, 'refs/heads/main')
        create.check(git(folder, 'rev-parse', 'FETCH_HEAD', output=True) == main, 'Channel advanced during review')
        git(folder, 'merge-base', '--is-ancestor', main, commit)
        existing = create.verify(git(folder, 'show', main + ':channel.json', output=True))
        create.check(create.version(existing['version']) < create.version(data['version']), 'Stale release draft')
        create.check(git(folder, 'show', main + ':publisher.pem', output=True) ==
                     create.PUBLIC_KEY.decode().strip(), 'Publisher changed')
    return commit


def publish(args):
    candidate = args.candidate.resolve(strict=True)
    create.check(not args.lab or args.action == 'verify', 'A lab release cannot be published')
    create.check((args.action == 'promote') == bool(args.images), 'Specify the image delivery mode on promotion')
    data = verify(candidate, args.public_key.resolve(strict=True), args.lab)
    tag = data['tag']
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp).resolve()
        if args.action == 'verify':
            stage_git(folder, candidate / 'site', tag, True)
            readback(folder, candidate, data, True)
            print('Verified clean source-free Git tree')
            return
        repo = 'repos/' + create.REPO
        settings = json.loads(run('gh', 'api', repo, output=True))
        create.check(settings['full_name'] == create.REPO and settings['visibility'] == 'public'
                     and settings['default_branch'] == 'main', 'Wrong distribution repository')
        immutable = json.loads(run('gh', 'api', repo + '/immutable-releases', output=True))
        create.check(immutable['enabled'], 'Enable immutable releases on the distribution repository')
        if args.action == 'stage':
            stage_git(folder, candidate / 'site', tag, False)
            releases = json.loads(gh('release', 'list', '--limit', '100', '--json', 'tagName,isDraft', output=True))
            existing = next((item for item in releases if item['tagName'] == tag), None)
            create.check(not existing or existing['isDraft'], 'Already published')
            if not existing:
                gh('release', 'create', tag, '--verify-tag', '--draft', '--title', 'ScorchKit Project ' + tag,
                   '--notes', 'Start with the distribution README. The full archive supports offline installation. '
                   'The signed channel binds the release to the image archives, commands and SPDX inventories.')
            draft = json.loads(gh('release', 'view', tag, '--json', 'assets,isDraft', output=True))
            create.check(draft['isDraft'], 'Expected draft')
            uploaded = {item['name'] for item in draft['assets']}
            pending = [file for file in sorted((candidate / 'assets').iterdir()) if file.name not in uploaded]
            if pending:
                gh('release', 'upload', tag, *pending)
        with tempfile.TemporaryDirectory() as tmp2:
            checkout = Path(tmp2).resolve()
            release = readback(checkout, candidate, data, False)
            if args.action != 'promote':
                return
            commit = promotion_head(checkout, data)
            if release['isDraft']:
                gh('release', 'edit', tag, '--draft=false', '--latest')
            published = json.loads(gh('release', 'view', tag, '--json', 'isDraft,isImmutable', output=True))
            create.check(published['isImmutable'] and not published['isDraft'], 'Release is not immutable')
            git(checkout, 'push', REMOTE, commit + ':refs/heads/main')
            git(checkout, 'fetch', '--quiet', REMOTE, 'main')
            tree(checkout, 'FETCH_HEAD', candidate / 'site')
            print('Published signed release and checked main', flush=True)
            if args.images == 'registry':
                gh('workflow', 'run', 'images.yml', '--ref', 'main')


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('verify', 'stage', 'promote', 'readback'))
    parser.add_argument('candidate', type=Path)
    parser.add_argument('--public-key', required=True, type=Path, help='independently kept verification key')
    parser.add_argument('--lab', action='store_true', help='test local verification only')
    parser.add_argument('--images', choices=('registry', 'downloads'), help='required for promotion')
    publish(parser.parse_args())
