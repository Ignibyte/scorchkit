#!/usr/bin/python3 -I
"""Install a verified project kit for one local user. Run from an extracted distribution."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import zipfile

# INSERT_CANDIDATE_VERIFIER

# Filled by package.py. Trust the installer only after verifying the outer archive.
KIT_DIGESTS = {}
HERE = Path(__file__).resolve().parent
COMMAND = 'scorchkit-project'
PLATFORMS = ('linux/arm64', 'linux/amd64')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def directory(path, create=False):
    if create:
        path.mkdir(mode=0o700, exist_ok=True)
    s = path.lstat()
    require(stat.S_ISDIR(s.st_mode) and s.st_uid == os.getuid() and not s.st_mode & 0o022
            and path.resolve() == path, 'Use physical, user-owned directories without shared write access')
    return path


def checked(path, expected, output=None):
    digest = hashlib.sha256()
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as source:
        s = os.fstat(source.fileno())
        require(stat.S_ISREG(s.st_mode) and s.st_size <= 2 ** 30, 'Expected a regular payload file')
        for block in iter(lambda: source.read(1024 * 1024), b''):
            digest.update(block)
            if output is not None:
                output.write(block)
    require(digest.hexdigest() == expected, 'Checksum mismatch for ' + path.name)


def engine():
    docker = shutil.which('docker')
    require(docker and Path(docker).is_absolute(), 'Install Docker with Compose and start the engine')
    env = {key: os.environ[key] for key in ('HOME', 'PATH', 'DOCKER_CONFIG', 'DOCKER_CONTEXT',
                                           'XDG_RUNTIME_DIR', 'TMPDIR') if key in os.environ}

    def query(*args):
        return subprocess.check_output([docker, *args], env=env, cwd=HERE, timeout=25,
                                       stderr=subprocess.DEVNULL, text=True).strip()

    host = os.environ.get('DOCKER_HOST') or query('context', 'inspect', '--format', '{{.Endpoints.docker.Host}}')
    require(host.startswith('unix:///'), 'Choose a local Docker engine with a Unix socket')
    env.pop('DOCKER_CONTEXT', None)
    env['DOCKER_HOST'] = host
    native = query('version', '--format', '{{.Server.Os}}/{{.Server.Arch}}')
    require(native in PLATFORMS, 'Use Docker with a Linux ARM64 or AMD64 engine')
    query('compose', 'version')
    return native, query


def verify_installed_images(target, query):
    # Missing local tags have verified offline archives. Never overwrite an existing conflict.
    release = verify_candidate(target)
    for image in release['images'].values():
        ref = image['image']
        if query('image', 'ls', '--quiet', '--filter', 'reference=' + ref):
            observed = query('image', 'inspect', '--format', '{{.Id}} {{.Os}}/{{.Architecture}}', ref)
            require(observed == image['id'] + ' ' + image['platform'],
                    'Existing image differs from the pinned release. Keep the previous installation.')


def current(link, releases):
    if not os.path.lexists(link):
        return None
    message = 'Preserving unrelated command at ' + str(link)
    require(link.is_symlink(), message)
    target = Path(os.readlink(link))
    require(target.name == COMMAND and target.parent.parent == releases, message)
    match = re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+-([0-9a-f]{16})', target.parent.name)
    require(match and target.resolve(strict=True) == target and target.is_file(), message)
    directory(target.parent)
    require(target.stat().st_size <= 8 << 20 and
            hashlib.sha256(target.read_bytes()).hexdigest()[:16] == match[1], message)
    return target


def prepare(platform, releases):
    files = KIT_DIGESTS[platform]
    source = HERE / platform.replace('/', '-')
    require(source.is_dir() and source.resolve() == source, 'Missing platform payload')
    checked(source / COMMAND, files[COMMAND])
    release = verify_candidate(source / COMMAND)
    version = release['version']
    require(re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version) and release['platform'] == platform,
            'Wrong release platform or version')
    dest = releases / (version + '-' + files[COMMAND][:16])
    if os.path.lexists(dest):
        directory(dest)
        for name, sha in files.items():
            checked(dest / name, sha)
        require(os.access(dest / COMMAND, os.X_OK), 'Installed command is not executable')
    else:
        with tempfile.TemporaryDirectory(dir=releases) as stage:
            draft = directory(Path(stage) / 'kit', True)
            for name, sha in files.items():
                with (draft / name).open('xb') as out:
                    checked(source / name, sha, out)
            (draft / COMMAND).chmod(0o700)
            require(not os.path.lexists(dest), 'Release destination changed')
            draft.rename(dest)
    return dest / COMMAND


def install(args, root, link, log):
    def record(state, platform=None):
        log.write(json.dumps(dict(time=int(time.time()), state=state, platform=platform,
                                  activate=args.activate)) + '\n')
        log.flush()

    record('requested')
    try:
        native, query = engine()
        platform = args.platform or native
        require(platform in KIT_DIGESTS, 'No matching payload. The candidate requires native Linux ARM64.')
        require(platform == native, 'A qualified native Docker platform is required')
        releases = directory(root / 'releases', True)
        previous = current(link, releases)
        if previous and args.activate:
            with zipfile.ZipFile(previous) as archive:
                prior = json.loads(archive.read('release.json'))
            require(prior.get('platform', 'linux/arm64') == platform,
                    'Keep the previous architecture and installation')
        target = prepare(platform, releases)
        if previous == target:
            result = 'already active'
        elif previous and not args.activate:
            result = 'staged'
        else:
            verify_installed_images(target, query)
            with tempfile.TemporaryDirectory(dir=link.parent) as tmp:
                pending = Path(tmp) / COMMAND
                pending.symlink_to(target)
                require(current(link, releases) == previous, 'Command changed during installation')
                if previous:
                    os.replace(pending, link)
                else:
                    link.symlink_to(target)
            result = 'activated'
    except BaseException:
        record('failed')
        raise
    record(result, platform)
    print(f'{platform} {result} at {target}')
    print('Local candidate. Service authorization is required for all hosts. No trusted hooks or live reviewer claim.')
    print('Use scorchkit-project create NAME for a local project. Run doctor in the project for host evidence.')
    if previous and previous != target:
        print(f'Previous executable at {previous}')
    if result == 'staged':
        print(f'The current command is unchanged. Follow the upgrade guide before using --platform {platform} --activate.')
    else:
        print('Add $HOME/.local/bin to PATH, then run scorchkit-project create my-project')


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--activate', action='store_true', help='switch an existing managed command')
    parser.add_argument('--platform', choices=PLATFORMS, help='require a specific native platform')
    args = parser.parse_args()
    require(KIT_DIGESTS, 'Use the installer inside a verified release archive')
    home = directory(Path.home())
    local = directory(home / '.local', True)
    root = directory(directory(local / 'share', True) / COMMAND, True)
    link = directory(local / 'bin', True) / COMMAND
    fd = os.open(root / 'install.ndjson', os.O_WRONLY | os.O_CREAT | os.O_APPEND |
                 os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    with os.fdopen(fd, 'a') as log:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1
                and not info.st_mode & 0o077, 'Invalid installation log')
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        install(args, root, link, log)


if __name__ == '__main__':
    try:
        main()
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, zipfile.BadZipFile) as exc:
        message = str(exc) if type(exc) is ValueError else 'Check local Docker, Compose, kit files and permissions'
        sys.exit('Installation stopped. ' + message)
