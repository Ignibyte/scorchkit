"""Verify a local build seal. External trust starts with the independently checked archive."""
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import zipfile


def verify_candidate(path):
    if path.stat().st_size > 8 << 20:
        raise ValueError('Oversized candidate')
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
        if (len(set(names)) != len(names) or sum(info.file_size for info in archive.infolist()) > 12 << 20
                or not {'release.json', 'candidate.pub', 'candidate.sig'}.issubset(names)):
            raise ValueError('Missing signed candidate')
        entries = {name: hashlib.sha256(archive.read(name)).hexdigest() for name in names
                   if name not in ('candidate.pub', 'candidate.sig')}
        data = json.dumps(entries, sort_keys=True, separators=(',', ':')).encode()
        release = json.loads(archive.read('release.json'))
        with tempfile.TemporaryDirectory() as scratch:
            key = Path(scratch) / 'candidate.pub'
            sig = Path(scratch) / 'candidate.sig'
            key.write_bytes(archive.read(key.name))
            sig.write_bytes(archive.read(sig.name))
            result = subprocess.run(['/usr/bin/openssl', 'dgst', '-sha256', '-verify', key, '-signature', sig],
                                    input=data, capture_output=True, timeout=10, env={'PATH': '/usr/bin:/bin'})
        if result.returncode:
            raise ValueError('Invalid candidate signature')
    images = release['images']
    if (set(images) != {'worker', 'runtime', 'database', 'builder'}
            or release['platform'] != 'linux/arm64' or images['worker']['id'] != release['worker']
            or any(image['platform'] != release['platform'] or image['file'] != name + '.tar.gz'
                   for name, image in images.items())):
        raise ValueError('Incomplete or unqualified project kit')
    return release
