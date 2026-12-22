"""Assemble prebuilt Docker payloads and a verified, per-user installer."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import zipfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
VERSION = '1.3.16'
IMAGE_VERSION = '1.3.16'
ARCHES = ('arm64', 'amd64')
RECIPES = (('runtime', 'scorchkit-project', 'Runtime'),
           ('builder', 'scorchkit-report-builder', 'Builder'),
           ('database', 'scorchkit-project-db', 'Database'))
MANAGED = ('.scorchkit/', '.agents/', '.omp/', 'docs/', 'AGENTS.md', 'compose.yaml', 'modules/README.md')


def checksum(path):
    digest = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def image(name, recipe, archive, platform):
    subprocess.run(['docker', 'build', '--load', '--provenance=false', '--platform=' + platform,
                    '-t', name, '-f', str(HERE / recipe), str(ROOT)], check=True, timeout=1800)
    return save_image(name, name, archive, platform)


def save_image(source, name, archive, platform):
    identity, actual = subprocess.check_output(
        ['docker', 'image', 'inspect', '--format', '{{.Id}} {{.Os}}/{{.Architecture}}', source],
        text=True, timeout=30).split()
    if actual != platform or not re.fullmatch('sha256:[0-9a-f]{64}', identity):
        raise ValueError('Unexpected Docker platform or image identity')
    ref = name + '-' + identity[7:23]
    existing = subprocess.run(['docker', 'image', 'inspect', '--format', '{{.Id}}', ref],
                              capture_output=True, text=True, timeout=30)
    if existing.returncode:
        subprocess.run(['docker', 'tag', identity, ref], check=True, timeout=30)
    elif existing.stdout.strip() != identity:
        raise ValueError('Retain the existing image and use a new release identity')
    with tempfile.TemporaryFile(dir=archive.parent) as raw:
        subprocess.run(['docker', 'save', ref], stdout=raw, check=True, timeout=300)
        raw.seek(0)
        with archive.open('xb') as output, gzip.GzipFile(fileobj=output, mode='wb', compresslevel=1, mtime=0) as out:
            shutil.copyfileobj(raw, out, length=1024 * 1024)
    return {'image': ref, 'id': identity, 'file': archive.name, 'checksum': checksum(archive),
            'platform': platform}


def asset(path):
    if path.resolve(strict=True) != path or not path.is_file() or not path.is_relative_to(ROOT):
        raise ValueError('Expected a regular release asset')
    return path.read_bytes()


def seal(entries):
    # Each local build has a disposable key. Never discover or load publisher credentials.
    digests = {name: hashlib.sha256(data).hexdigest() for name, data in entries.items()}
    data = json.dumps(digests, sort_keys=True, separators=(',', ':')).encode()
    with tempfile.TemporaryDirectory() as scratch:
        key = Path(scratch) / 'local.pem'

        def run(*args, body=b''):
            return subprocess.run(['/usr/bin/openssl', *args], env={'PATH': '/usr/bin:/bin'}, timeout=10,
                                  check=True, capture_output=True, input=body).stdout

        run('ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', key)
        entries['candidate.pub'] = run('ec', '-in', key, '-pubout')
        entries['candidate.sig'] = run('dgst', '-sha256', '-sign', key, body=data)


def build_cli(destination, images, version=VERSION):
    template = HERE / 'template'
    names = asset(HERE / 'template-files.txt').decode().splitlines()
    files = {name: asset(template / name) for name in names}
    for label, key in [('@ENGINE@', 'runtime'), ('@DATABASE@', 'database')]:
        files['compose.yaml'] = files['compose.yaml'].replace(label.encode(), images[key]['image'].encode())
    platform = images['runtime']['platform']
    if any(item['platform'] != platform for item in images.values()):
        raise ValueError('Mixed image architectures')
    files['compose.yaml'] = files['compose.yaml'].replace(b'@PLATFORM@', platform.encode())
    for role in ('build', 'audit', 'session', 'tenancy', 'close'):
        path = f'.agents/skills/scorchkit-review-{role}/SKILL.md'
        files[path] = asset(ROOT / path)
    files['.scorchkit/version.json'] = json.dumps({'version': version, 'report_abi': 1}).encode() + b'\n'
    # The editable guide stays outside the 1.0 managed layout for rollback.
    managed = {name: hashlib.sha256(data).hexdigest() for name, data in files.items()
               if name.startswith(MANAGED) and not name.startswith('.agents/skills/scorchkit-model-setup/')}
    worker = asset(HERE / 'runtime/src/worker.id').decode().strip()
    if not re.fullmatch('sha256:[0-9a-f]{64}', worker):
        raise ValueError('Invalid worker identity')
    manifest = dict(version=version, images=images, managed=managed, platform=platform, worker=worker)
    cmd = destination / 'scorchkit-project'
    with cmd.open('xb') as f:
        f.write(b'#!/usr/bin/python3 -I\n')
        with zipfile.ZipFile(f, 'w') as z:
            entries = {name: asset(HERE / 'installer' / name)
                       for name in ('__main__.py', 'managed.py', 'capabilities.py', 'containers.py', 'files.py')}
            entries['attestation.py'] = asset(HERE / 'attestation.py')
            entries['defense.py'] = asset(HERE.parent / 'defense/defense.py')
            entries['release.json'] = json.dumps(manifest, sort_keys=True).encode()
            entries.update({'template/' + name: data for name, data in files.items()})
            seal(entries)
            for name, data in sorted(entries.items()):
                z.writestr(zipfile.ZipInfo(name), data, compress_type=zipfile.ZIP_DEFLATED)
    cmd.chmod(0o755)


def checksums(folder):
    items = {p.relative_to(folder).as_posix(): checksum(p) for p in sorted(folder.rglob('*')) if p.is_file()}
    (folder / 'SHA256SUMS').write_text(''.join(f'{sha}  {name}\n' for name, sha in items.items()))
    return items


def payload(folder, arch):
    folder.mkdir(mode=0o700)
    worker = asset(HERE / 'runtime/src/worker.id').decode().strip()
    if arch != 'arm64' or not re.fullmatch('sha256:[0-9a-f]{64}', worker):
        raise ValueError('A verified native worker is required for this architecture')
    selected = save_image(worker, f'scorchkit-project-worker:{IMAGE_VERSION}-{arch}',
                          folder / 'worker.tar.gz', 'linux/' + arch)
    if selected['id'] != worker:
        raise ValueError('Wrong installed worker')
    images = {key: image(f'{name}:{IMAGE_VERSION}-{arch}', recipe + '.Dockerfile',
                         folder / (key + '.tar.gz'), 'linux/' + arch)
              for key, name, recipe in RECIPES}
    images['worker'] = selected
    build_cli(folder, images)
    for name in ('LICENSE', 'README.md'):
        shutil.copyfile(folder.parent / name, folder / name)
    result = checksums(folder)
    result['SHA256SUMS'] = checksum(folder / 'SHA256SUMS')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path, help='new directory, archive is written beside it')
    parser.add_argument('--arch', choices=ARCHES, action='append', help='limit the bundle to this architecture')
    args = parser.parse_args()
    if args.arch and any(a != 'arm64' for a in args.arch):
        parser.error('No qualified native AMD64 Kali worker in this candidate')
    dest = args.output.absolute()
    bundle = dest.with_name(dest.name + '.tar.gz')
    sha = dest.with_name(bundle.name + '.sha256')
    if (not dest.parent.is_dir() or dest.parent.resolve() != dest.parent
            or any(p.exists() or p.is_symlink() for p in [dest, bundle, sha])):
        parser.error('Choose a new output name under an existing physical, private directory')
    with tempfile.TemporaryDirectory(dir=dest.parent) as temp:
        kit = Path(temp) / 'kit'
        kit.mkdir(mode=0o700)
        for source in (ROOT / 'LICENSE', HERE / 'README.md'):
            (kit / source.name).write_bytes(asset(source))
        manifest = {'linux/' + a: payload(kit / ('linux-' + a), a) for a in dict.fromkeys(args.arch or ['arm64'])}
        script = asset(HERE / 'install.py').replace(b'KIT_DIGESTS = {}',
                                                     b'KIT_DIGESTS = ' + json.dumps(manifest, sort_keys=True).encode())
        script = script.replace(b'# INSERT_CANDIDATE_VERIFIER', asset(HERE / 'attestation.py'))
        (kit / 'install.py').write_bytes(script)
        checksums(kit)
        # The payloads are already compressed. Keep the release archive streaming and inexpensive.
        archived = Path(temp) / 'kit.tar.gz'
        with tarfile.open(archived, 'w:gz', compresslevel=1) as out:
            def private(info):
                info.uid = info.gid = 0
                info.uname = info.gname = ''
                info.mode = 0o700 if info.isdir() or info.name.endswith('/scorchkit-project') else 0o600
                return info
            out.add(kit, arcname='scorchkit-project-' + VERSION, filter=private)
        digest = checksum(archived)
        kit.rename(dest)
        archived.rename(bundle)
        with sha.open('x') as f:
            f.write(f'{digest}  {bundle.name}\n')
    print(f'Kit {VERSION} at {bundle}. Trusted archive SHA-256 {digest}')


if __name__ == '__main__':
    main()
