"""Reassemble signed platform archives as a two-platform OCI image index."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile

import create

LIMIT = 2 << 30
OCI = 'application/vnd.oci.image.'


def file_info(path):
    size = path.stat().st_size
    create.check(path.is_file() and not path.is_symlink() and 0 < size <= LIMIT, 'Unbounded release file')
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return {'size': size, 'sha256': h.hexdigest()}


def copy_bounded(source, destination, maximum):
    total = 0
    with destination.open('xb') as f:
        for chunk in iter(lambda: source.read(1 << 20), b''):
            total += len(chunk)
            create.check(total <= maximum, 'Expanded archive exceeds budget')
            f.write(chunk)


def blob(layout, descriptor):
    identity = descriptor['digest']
    create.check(re.fullmatch('sha256:[0-9a-f]{64}', identity), 'Unexpected OCI digest')
    file = layout / 'blobs/sha256' / identity[7:]
    create.check(file_info(file) == {'sha256': identity[7:], 'size': descriptor['size']}, 'Changed OCI content')
    return file


def inspect_elf(layer, arch):
    with tarfile.open(layer, 'r:*') as tar:
        regular = [m for m in tar if not m.isdir()]
        create.check(len(regular) == 1 and regular[0].name == 'usr/local/bin/scorchkit'
                     and regular[0].isfile() and 64 <= regular[0].size <= 150 << 20, 'Unexpected runtime payload')
        data = tar.extractfile(regular[0]).read(64)
        expected = {'linux/arm64': 183, 'linux/amd64': 62}
        create.check(data[:6] == b'\x7fELF\x02\x01' and int.from_bytes(data[18:20], 'little') == expected[arch],
                     'Unexpected runtime architecture')


def image(layout, raw, item, key, arch):
    blobs = layout / 'blobs/sha256'
    blobs.mkdir(parents=True, exist_ok=True)
    seen = set()
    with tarfile.open(raw) as tar:
        index = json.load(tar.extractfile('index.json'))
        create.check(len(index['manifests']) == 1, 'Expected exactly one platform in input')
        descriptor = index['manifests'][0]
        create.check(descriptor['digest'] == item['id'] and descriptor['mediaType'] == OCI + 'manifest.v1+json',
                     'OCI manifest differs from the project kit')
        for member in tar:
            if not member.isfile() or not re.fullmatch(r'blobs/sha256/[0-9a-f]{64}', member.name):
                continue
            target = layout / member.name
            create.check(member.name not in seen, 'Duplicate blob')
            seen.add(member.name)
            if not target.exists():
                copy_bounded(tar.extractfile(member), target, LIMIT)
    metadata = json.loads(blob(layout, descriptor).read_bytes())
    config = json.loads(blob(layout, metadata['config']).read_bytes())
    create.check(config['os'] + '/' + config['architecture'] == arch == item['platform'], 'Wrong platform image')
    layers = [blob(layout, layer) for layer in metadata['layers']]
    if key == 'runtime':
        inspect_elf(layers[-1], arch)
    entry = {name: descriptor[name] for name in ('mediaType', 'digest', 'size')}
    entry['platform'] = {'os': 'linux', 'architecture': config['architecture']}
    return entry


def build_index(layout, assets, release, key, scratch):
    descriptors = []
    for platform in create.PLATFORMS:
        file = key + '-' + platform.replace('/', '-') + '.tar.gz'
        source = assets / file
        create.check(file_info(source) == release['assets'][file], 'Unexpected Docker archive')
        raw = scratch / 'image.tar'
        with gzip.open(source) as data:
            copy_bounded(data, raw, LIMIT)
        item = release['platforms'][platform]['images'][key]
        descriptors.append(image(layout, raw, dict(item, platform=platform), key, platform))
        raw.unlink()
    (layout / 'oci-layout').write_text('{"imageLayoutVersion":"1.0.0"}')
    index = json.dumps({'schemaVersion': 2, 'mediaType': OCI + 'index.v1+json', 'manifests': descriptors},
                       sort_keys=True, separators=(',', ':')).encode()
    create.check('sha256:' + create.digest(index) == release['indexes'][key], 'Image index differs from signature')
    (layout / 'index.json').write_bytes(index)


def registry_digest(ref, platform=None):
    args = ['crane', 'digest']
    if platform:
        args.extend(['--platform', platform])
    result = subprocess.run([*args, ref], capture_output=True, timeout=90, text=True)
    if result.returncode:
        create.check('MANIFEST_UNKNOWN' in result.stderr or 'NAME_UNKNOWN' in result.stderr
                     or '404' in result.stderr, 'Registry lookup failed')
        return None
    return result.stdout.strip()


def push(assets, site, publish):
    release = create.verify(create.read(site / 'channel.json', 131072))
    create.check(subprocess.check_output(['crane', 'version'], text=True, timeout=10).strip() == '0.22.1',
                 'Use the pinned crane 0.22.1')
    with tempfile.TemporaryDirectory() as temp:
        scratch = Path(temp)
        for key in create.IMAGES:
            build_index(scratch / key, assets, release, key, scratch)
        for key, name in create.IMAGES.items():
            ref = create.REGISTRY + '/' + name + ':' + release['tag']
            expected = release['indexes'][key]
            actual = registry_digest(ref)
            if not actual and publish:
                print('Publishing', ref, flush=True)
                subprocess.run(['crane', 'push', '--index', scratch / key, ref], check=True, timeout=900)
                actual = registry_digest(ref)
            create.check(actual == expected, 'Missing image or conflicting published tag. Refusing replacement.')
            for platform, kit in release['platforms'].items():
                create.check(registry_digest(ref, platform) == kit['images'][key]['id'], 'Platform readback mismatch')
            print('Verified', ref, expected, flush=True)


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('assets', type=Path)
    parser.add_argument('--publish', action='store_true')
    options = parser.parse_args()
    push(options.assets, Path(__file__).resolve().parent, options.publish)
