#!/usr/bin/python3 -I
"""Install the checked defense client for one locally built Docker image."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile


def require(condition, message):
    if not condition:
        sys.exit(message)


def same_install(path, client):
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_size != len(client):
        return False
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        info = os.fstat(stream.fileno())
        return (os.path.samestat(before, info) and info.st_uid == os.getuid()
                and stat.S_IMODE(info.st_mode) == 0o700 and stream.read(len(client) + 1) == client)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('image', help='Immutable image ID from the trusted local build')
    args = parser.parse_args()
    require(re.fullmatch('sha256:[0-9a-f]{64}', args.image), 'Expected an image ID.')
    binary = shutil.which('docker')
    require(binary and os.path.isabs(binary), 'Local Docker CLI required.')
    docker = Path(binary).resolve(strict=True)
    require(docker.stat().st_uid in (0, os.getuid()) and not docker.stat().st_mode & 0o022,
            'Use a trusted Docker CLI.')
    directory = Path.home()
    for part in ('', '.local', 'bin'):
        if part:
            directory = directory / part
            directory.mkdir(exist_ok=True, mode=0o700)
        info = directory.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o022,
                'Use an owner-controlled installation directory.')
    dest = directory / 'scorchkit-defense'
    source = Path(__file__).with_name('defense.py').read_text(encoding='utf-8')
    client = source.replace('IMAGE = None', 'IMAGE = ' + repr(args.image)).replace(
        'DOCKER = None', 'DOCKER = ' + repr(str(docker))).encode()
    installed = os.path.lexists(dest)
    if installed:
        require(same_install(dest, client), 'Preserving the existing command. Choose a clean installation.')
    print('scorchkit-defense install requested', file=sys.stderr)
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        staged = Path(tmp) / dest.name
        staged.write_bytes(client)
        staged.chmod(0o700)
        fixture = Path(tmp) / 'example.json'
        fixture.write_bytes(b'{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}')
        result = subprocess.run([str(staged), 'scan', str(fixture), '--format', 'cyclone_dx'],
                                capture_output=True, timeout=50)
        require(result.returncode == 0 and json.loads(result.stdout)['review']['status'] == 'empty',
                'Local image check failed. No command was installed.')
        if not installed:
            os.link(staged, dest)
        require(same_install(dest, client), 'The destination changed during installation.')
    print('scorchkit-defense install completed', file=sys.stderr)
    print(dest)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError, KeyError):
        sys.exit('Could not validate the local installation.')
