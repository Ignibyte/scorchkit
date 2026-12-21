"""Build the portable review kit from a trusted checkout on a Linux ARM64 Docker host."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import zipfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
VERSION = '1.1.0'
IMAGE_VERSION = '1.0.0'
MANAGED = ('.scorchkit/', '.agents/', '.omp/', 'docs/', 'AGENTS.md', 'compose.yaml', 'modules/README.md')


def checksum(path):
    digest = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def image(name, recipe, archive):
    subprocess.run(['docker', 'build', '--provenance=false', '--platform=linux/arm64',
                    '-t', name, '-f', str(HERE / recipe), str(ROOT)], check=True, timeout=1200)
    identity = subprocess.check_output(['docker', 'image', 'inspect', '--format',
                                        '{{.Id}}', name], text=True, timeout=30).strip()
    if not re.fullmatch('sha256:[0-9a-f]{64}', identity):
        raise ValueError('Unexpected Docker image identity')
    ref = name + '-' + identity[7:23]
    subprocess.run(['docker', 'tag', name, ref], check=True, timeout=30)
    with gzip.open(archive, 'wb', compresslevel=1) as out:
        with subprocess.Popen(['docker', 'save', ref], stdout=subprocess.PIPE) as proc:
            shutil.copyfileobj(proc.stdout, out, length=1024 * 1024)
            if proc.wait(timeout=180):
                raise ValueError('Docker export failed')
    return {'image': ref, 'id': identity, 'file': archive.name, 'checksum': checksum(archive)}


def asset(path):
    if path.resolve(strict=True) != path or not path.is_file() or not path.is_relative_to(ROOT):
        raise ValueError('Expected a regular release asset')
    return path.read_bytes()


def build_cli(destination, images, version=VERSION):
    template = HERE / 'template'
    names = asset(HERE / 'template-files.txt').decode().splitlines()
    files = {name: asset(template / name) for name in names}
    files['compose.yaml'] = files['compose.yaml'].replace(b'@ENGINE@', images['runtime']['image'].encode())
    for role in ('build', 'audit', 'session', 'tenancy', 'close'):
        path = f'.agents/skills/scorchkit-review-{role}/SKILL.md'
        files[path] = asset(ROOT / path)
    files['.scorchkit/version.json'] = json.dumps({'version': version, 'report_abi': 1}).encode() + b'\n'
    # The provider setup guide is an editable starter. Keep the 1.0 managed layout for rollback.
    managed = {name: hashlib.sha256(data).hexdigest() for name, data in files.items()
               if name.startswith(MANAGED) and not name.startswith('.agents/skills/scorchkit-model-setup/')}
    manifest = dict(version=version, images=images, managed=managed)
    cmd = destination / 'scorchkit-project'
    with cmd.open('xb') as f:
        f.write(b'#!/usr/bin/python3 -I\n')
        with zipfile.ZipFile(f, 'w', compression=zipfile.ZIP_DEFLATED) as z:
            for name in ('__main__.py', 'containers.py', 'files.py'):
                z.writestr(name, asset(HERE / 'installer' / name))
            z.writestr('release.json', json.dumps(manifest, sort_keys=True))
            for path, data in sorted(files.items()):
                z.writestr('template/' + path, data)
    cmd.chmod(0o755)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    dest = parser.parse_args().output.absolute()
    if dest.exists() or dest.is_symlink() or not dest.parent.is_dir():
        parser.error('Choose a new output directory under an existing private directory')
    with tempfile.TemporaryDirectory(dir=dest.parent) as scratch:
        kit = Path(scratch) / 'kit'
        kit.mkdir(mode=0o700)
        images = {key: image(f'{name}:{IMAGE_VERSION}', recipe + '.Dockerfile', kit / (key + '.tar.gz'))
                  for key, name, recipe in [('runtime', 'scorchkit-project', 'Runtime'),
                                            ('builder', 'scorchkit-report-builder', 'Builder')]}
        build_cli(kit, images)
        for source in (ROOT / 'LICENSE', HERE / 'README.md'):
            shutil.copyfile(source, kit / source.name)
        entries = [f'{checksum(p)}  {p.name}\n' for p in sorted(kit.iterdir())]
        (kit / 'SHA256SUMS').write_text(''.join(entries))
        kit.rename(dest)
    print(f'Kit {VERSION} at {dest}. Trusted CLI SHA-256 {checksum(dest / "scorchkit-project")}')


if __name__ == '__main__':
    main()
