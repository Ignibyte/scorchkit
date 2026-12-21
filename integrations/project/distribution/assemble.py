"""Private maintainer tool. Turn a verified offline kit into a signed publication candidate."""
import argparse
import base64
import gzip
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import zipfile

import create
from registry import OCI, copy_bounded, file_info, image

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
LIMIT = 2 << 30
LAB = '127.0.0.1:54692'


def encode(value):
    return json.dumps(value, separators=(',', ':'), sort_keys=True).encode()


def extract(archive, folder, ver):
    common = {'LICENSE', 'README.md', 'SHA256SUMS'}
    files = common | {'install.py'}
    for arch in create.PLATFORMS:
        parts = common | {create.COMMAND, 'runtime.tar.gz', 'builder.tar.gz', 'database.tar.gz'}
        files.update(arch.replace('/', '-') + '/' + f for f in parts)
    prefix = 'scorchkit-project-' + ver + '/'
    directories = {prefix[:-1]} | {prefix + name.replace('/', '-') for name in create.PLATFORMS}
    remaining = LIMIT
    with tarfile.open(archive, 'r|gz') as src:
        for member in src:
            create.check(member.uid == member.gid == 0 and not member.uname and not member.gname
                         and set(member.pax_headers) <= {'mtime'} and not member.linkname,
                         'Unexpected release metadata')
            if member.isdir():
                create.check(member.name in directories, 'Unexpected release directory')
                directories.remove(member.name)
                continue
            name = member.name.removeprefix(prefix)
            create.check(member.isfile() and member.name.startswith(prefix) and name in files, 'Unexpected kit asset')
            files.remove(name)
            path = folder / name
            path.parent.mkdir(exist_ok=True)
            remaining -= member.size
            create.check(remaining >= 0, 'Oversized kit')
            copy_bounded(src.extractfile(member), path, member.size)
    create.check(not files and not directories, 'Incomplete release kit')


def sbom(source, name, version, output):
    path = output / (name + '.spdx.json')
    env = dict(os.environ, SYFT_CHECK_FOR_APP_UPDATE='false')
    with path.open('xb') as dst:
        subprocess.run(['syft', 'scan', source, '-o', 'spdx-json', '--source-name', name,
                        '--source-version', version, '-q'], check=True, timeout=300, env=env, stdout=dst)
    doc = json.loads(create.read(path, 48 << 20))
    create.check(doc['spdxVersion'].startswith('SPDX-2.') and doc['packages'], 'Missing package inventory')
    create.check(not any(s in path.read_bytes() for s in (b'/Users/', b'/Volumes/', b'/private/tmp/')),
                 'Host path in SBOM')
    return path.name


def material(revision, name):
    path = name if name.startswith('.agents/') or name == 'LICENSE' else 'integrations/project/' + name
    return subprocess.check_output(['git', 'show', revision + ':' + path], cwd=ROOT, timeout=20)


def provenance(revision, ver, source):
    names = ['package.py', 'Runtime.Dockerfile', 'Builder.Dockerfile', 'Database.Dockerfile',
             'runtime/Cargo.lock', 'runtime/Cargo.toml', 'runtime/src/main.rs', 'build-module']
    inputs = {name: material(revision, name) for name in names}
    base = inputs['Runtime.Dockerfile'].splitlines()[0].split()[1]
    create.check(re.fullmatch(rb'rust:[\w.-]+@sha256:[a-f0-9]{64}', base)
                 and inputs['Builder.Dockerfile'].splitlines()[0] == b'FROM ' + base
                 and b'cargo build --locked --release -j 3 &&' in inputs['Runtime.Dockerfile']
                 and ("VERSION = '" + ver + "'").encode() in inputs['package.py'].splitlines(),
                 'Review changed project build recipe')
    summaries = {}
    for arch in create.PLATFORMS:
        folder = source / arch.replace('/', '-')
        checks = {p.name: file_info(p)['sha256'] for p in folder.iterdir() if p.name != 'SHA256SUMS'}
        create.check(create.read(folder / 'SHA256SUMS') == ''.join(
            f'{checks[k]}  {k}\n' for k in sorted(checks)).encode(), 'Changed platform checksums')
        summaries[arch] = dict(checks, SHA256SUMS=file_info(folder / 'SHA256SUMS')['sha256'])
    installer = material(revision, 'install.py').replace(
        b'KIT_DIGESTS = {}', b'KIT_DIGESTS = ' + json.dumps(summaries, sort_keys=True).encode())
    create.check(create.read(source / 'install.py') == installer, 'Offline installer differs from revision')
    for name in ('LICENSE', 'README.md'):
        expected = material(revision, name)
        for folder in (source, source / 'linux-arm64', source / 'linux-amd64'):
            create.check(create.read(folder / name) == expected, 'Changed release documentation')
    return dict(toolchain=base.decode(), profile='cargo build --locked --release', features=['default'],
                materials={name: create.digest(blob) for name, blob in inputs.items()},
                source_link='maintainer attestation')


def validate_cli(cli, arch, ver, revision):
    with zipfile.ZipFile(cli) as archive:
        allowed = {'template/' + n for n in material(revision, 'template-files.txt').decode().splitlines()}
        allowed.update('template/.agents/skills/scorchkit-review-' + r + '/SKILL.md'
                       for r in ('build', 'audit', 'session', 'tenancy', 'close'))
        allowed.update(['template/.scorchkit/version.json', 'release.json', 'files.py', 'containers.py', '__main__.py'])
        create.check(sorted(archive.namelist()) == sorted(allowed), 'Unreviewed CLI content')
        meta = json.loads(archive.read('release.json'))
        create.check(meta['version'] == ver and meta['platform'] == arch, 'Mismatched project version')
        create.check(set(meta['images']) == set(create.IMAGES), 'Incomplete image set')
        for name in allowed - {'release.json'}:
            if name == 'template/.scorchkit/version.json':
                expected = json.dumps({'version': ver, 'report_abi': 1}).encode() + b'\n'
            else:
                src = name if name.startswith('template/') else 'installer/' + name
                if src.startswith('template/.agents/skills/scorchkit-review-'):
                    src = src.removeprefix('template/')
                expected = material(revision, src)
                if name == 'template/compose.yaml':
                    expected = expected.replace(b'@PLATFORM@', arch.encode())
                    for label, key in [(b'@ENGINE@', 'runtime'), (b'@DATABASE@', 'database')]:
                        expected = expected.replace(label, meta['images'][key]['image'].encode())
            create.check(archive.read(name) == expected, 'CLI differs from source revision: ' + name)
        for entry, sha in meta['managed'].items():
            create.check(create.digest(archive.read('template/' + entry)) == sha, 'Altered managed file')
    return meta


def assemble(args, work):
    source = work / 'input'
    source.mkdir()
    archive = args.archive.resolve(strict=True)
    archive_info = file_info(archive)
    create.check(archive_info['sha256'] == args.sha256, 'Unexpected kit digest')
    ver = args.version
    create.version(ver)
    extract(archive, source, ver)
    create.check(file_info(archive) == archive_info, 'Release input changed')
    signer = args.key.absolute()
    attrs = signer.lstat()
    create.check(stat.S_ISREG(attrs.st_mode) and attrs.st_uid == os.getuid() and attrs.st_nlink == 1
                 and not attrs.st_mode & 0o077 and signer.resolve() == signer and not signer.is_relative_to(ROOT),
                 'Keep the signing key in a private file outside the checkout')
    pub = subprocess.check_output(['/usr/bin/openssl', 'ec', '-in', signer, '-pubout'], stderr=subprocess.DEVNULL,
                                  stdin=subprocess.DEVNULL, timeout=10)
    create.check(re.fullmatch(r'[a-f0-9]{40}', args.revision), 'Use an immutable source revision')
    create.check(subprocess.check_output(['git', 'rev-parse', '--verify', args.revision + '^{commit}'],
                                         cwd=ROOT, text=True, timeout=15).strip() == args.revision, 'Missing source')
    syft = subprocess.check_output(['syft', 'version', '-o', 'json'], timeout=20)
    create.check(json.loads(syft)['version'] == '1.50.0', 'Use Syft 1.50.0')
    out = work / 'candidate'
    site, assets = out / 'site', out / 'assets'
    site.mkdir(parents=True)
    assets.mkdir()
    registry = LAB if args.lab else create.REGISTRY
    launcher = create.read(HERE / 'create.py').replace(b'PUBLIC_KEY = b\'\'', b'PUBLIC_KEY = ' + repr(pub).encode())
    launcher = launcher.replace(b"REGISTRY = 'ghcr.io/ignibyte'", b'REGISTRY = ' + repr(registry).encode())
    create.check(pub and repr(pub).encode() in launcher, 'Missing trusted key')
    (site / 'create.py').write_bytes(launcher)
    (site / 'create.py').chmod(0o755)
    shutil.copyfile(source / 'LICENSE', site / 'LICENSE')
    shutil.copyfile(HERE / 'START.md', site / 'README.md')
    shutil.copyfile(HERE / 'registry.py', site / 'registry.py')
    (site / '.github/workflows').mkdir(parents=True)
    shutil.copyfile(HERE / 'images.yml', site / '.github/workflows/images.yml')
    (site / 'publisher.pem').write_bytes(pub)
    (site / 'package.json').write_bytes(encode({'name': '@ignibyte/create-scorchkit', 'private': True,
                                              'version': ver, 'license': 'MIT', 'bin': {'create-scorchkit': 'create.py'},
                                              'files': ['create.py', 'publisher.pem', 'channel.json']}) + b'\n')
    catalog = {'schema': 'scorchkit.project-release/v1', 'repository': create.REPO,
               'registry': registry, 'version': ver, 'tag': 'v' + ver, 'revision': args.revision,
               **provenance(args.revision, ver, source),
               'platforms': {}, 'indexes': {}, 'offline': dict(archive_info, name=archive.name)}
    create.check(archive.name == 'scorchkit-project-' + ver + '.tar.gz', 'Unexpected release filename')
    shutil.copyfile(archive, assets / archive.name)
    entries = {key: [] for key in create.IMAGES}
    for platform in create.PLATFORMS:
        arch = platform.replace('/', '-')
        dest = site / 'cli' / arch
        dest.mkdir(parents=True)
        cli = dest / create.COMMAND
        shutil.copyfile(source / arch / create.COMMAND, cli)
        meta = validate_cli(cli, platform, ver, args.revision)
        target = dict(file_info(cli), images={})
        catalog['platforms'][platform] = target
        target['sbom'] = sbom('dir:' + str(dest), 'kit-' + arch, ver, assets)
        for key, repository in create.IMAGES.items():
            print('Checking', key, arch, flush=True)
            item = meta['images'][key]
            bundle = source / arch / (key + '.tar.gz')
            create.check(bundle.stat().st_size <= 512 << 20
                         and item['checksum'] == file_info(bundle)['sha256'] and item['file'] == bundle.name,
                         'Changed image archive')
            shutil.copyfile(bundle, assets / (key + '-' + arch + '.tar.gz'))
            raw = work / 'image.tar'
            with gzip.open(bundle) as gz:
                copy_bounded(gz, raw, LIMIT)
            layout = out / 'images' / key
            entries[key].append(image(layout, raw, item, key, platform))
            target['images'][key] = {'id': item['id'], 'sbom': sbom('docker-archive:' + str(raw),
                                                                    repository + '-' + arch, ver, assets)}
            raw.unlink()
    for key, manifests in entries.items():
        layout = out / 'images' / key
        (layout / 'oci-layout').write_bytes(encode({'imageLayoutVersion': '1.0.0'}))
        index = encode({'schemaVersion': 2, 'mediaType': OCI + 'index.v1+json', 'manifests': manifests})
        (layout / 'index.json').write_bytes(index)
        catalog['indexes'][key] = 'sha256:' + create.digest(index)
    sbom('dir:' + str(site), 'bootstrap', ver, assets)
    catalog['assets'] = {f.name: file_info(f) for f in assets.iterdir()}
    catalog['files'] = {p.relative_to(site).as_posix(): file_info(p) for p in site.rglob('*') if p.is_file()}
    data = encode(catalog)
    signature = subprocess.check_output(['/usr/bin/openssl', 'dgst', '-sha256', '-sign', signer],
                                        input=data, timeout=15)
    signed = encode({'payload': base64.b64encode(data).decode(), 'signature': base64.b64encode(signature).decode()})
    (site / 'channel.json').write_bytes(signed)
    (assets / 'channel.json').write_bytes(signed)
    create.PUBLIC_KEY, create.REGISTRY = pub, registry
    create.check(create.verify(signed) == catalog, 'Signed release verification failed')
    return out


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('--version', required=True)
    parser.add_argument('--revision', required=True)
    parser.add_argument('--sha256', required=True)
    parser.add_argument('--key', required=True, type=Path)
    parser.add_argument('--lab', action='store_true', help='bind the signature and bootstrap to loopback only')
    args = parser.parse_args()
    out = args.output.absolute()
    create.directory(out.parent)
    create.check(not os.path.lexists(out), 'Choose a new private output directory')
    with tempfile.TemporaryDirectory(dir=out.parent) as stage:
        result = assemble(args, Path(stage))
        create.check(not os.path.lexists(out), 'Output changed')
        result.rename(out)
    print('Signed candidate at', out)


if __name__ == '__main__':
    main()
