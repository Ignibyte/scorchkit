#!/usr/bin/python3 -I
"""Create a project in the current directory or manage an installed signed kit."""
import argparse
import base64
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit
import zipfile

# The publisher pins the verification key. The release channel cannot change it.
PUBLIC_KEY = b''
REGISTRY = 'ghcr.io/ignibyte'
REPO = 'Ignibyte/scorchkit-distribution'
RAW = 'https://raw.githubusercontent.com/' + REPO + '/'
COMMAND = 'scorchkit-project'
PLATFORMS = ('linux/arm64', 'linux/amd64')
IMAGES = {'runtime': 'scorchkit-runtime', 'database': 'scorchkit-database', 'builder': 'scorchkit-builder'}
HOME = Path.home()
BIN = HOME / '.local/bin'
ROOT = HOME / '.local/share/scorchkit-project/channel'
HERE = Path(__file__).resolve()
LINK = BIN / COMMAND
MAX_CLI = 2 << 20


def check(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def version(value):
    check(isinstance(value, str) and re.fullmatch(r'(?:0|[1-9]\d{0,5})(?:\.(?:0|[1-9]\d{0,5})){2}', value, re.ASCII),
          'Invalid release version')
    return tuple(map(int, value.split('.')))


def directory(path, create=False):
    if create:
        path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    check(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o022
          and path.resolve() == path, 'Use physical, user-owned directories without shared write access')
    return path


def read(path, limit=MAX_CLI):
    check(path.resolve(strict=True) == path, 'Linked release file')
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        info = os.fstat(stream.fileno())
        check(stat.S_ISREG(info.st_mode) and info.st_size <= limit, 'Expected a bounded regular file')
        data = stream.read(limit + 1)
        check(len(data) == info.st_size, 'File changed during read')
        return data


def record(action, state):
    fd = os.open(ROOT / 'events.ndjson', os.O_WRONLY | os.O_APPEND | os.O_CREAT |
                 os.O_NONBLOCK | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'a') as log:
        info = os.fstat(fd)
        check(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
              and info.st_nlink == 1 and not info.st_mode & 0o077, 'Untrusted channel log')
        log.write(json.dumps(dict(time=int(time.time()), action=action, state=state)) + '\n')


@contextlib.contextmanager
def event(action):
    record(action, 'requested')
    try:
        yield
    except BaseException:
        record(action, 'failed')
        raise
    record(action, 'complete')


@contextlib.contextmanager
def exclusive():
    fd = os.open(ROOT / 'lock', os.O_RDWR | os.O_CREAT | os.O_NONBLOCK | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'r+b') as lock:
        info = os.fstat(fd)
        check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.getuid()
              and not info.st_mode & 0o077, 'Untrusted channel lock')
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def verify(envelope):
    wrapper = json.loads(envelope)
    check(set(wrapper) == {'payload', 'signature'} and PUBLIC_KEY, 'Missing signed release')
    body = base64.b64decode(wrapper['payload'], validate=True)
    signature = base64.b64decode(wrapper['signature'], validate=True)
    with tempfile.TemporaryDirectory() as scratch:
        key = Path(scratch) / 'publisher.pem'
        sig = Path(scratch) / 'channel.sig'
        key.write_bytes(PUBLIC_KEY)
        sig.write_bytes(signature)
        result = subprocess.run(['/usr/bin/openssl', 'dgst', '-sha256', '-verify', key, '-signature', sig],
                                input=body, capture_output=True, timeout=10, env={'PATH': '/usr/bin:/bin'})
        check(result.returncode == 0, 'Invalid release signature')
    data = json.loads(body)
    version(data['version'])
    check(data['schema'] == 'scorchkit.project-release/v1' and data['repository'] == REPO
          and data['registry'] == REGISTRY and data['tag'] == 'v' + data['version']
          and set(data['platforms']) == set(PLATFORMS)
          and re.fullmatch('[0-9a-f]{40}', data['revision']), 'Wrong distribution identity')
    return data


def fetch(source, ref, file, limit):
    # Never use credentials, arbitrary URLs, a redirect, or a project-supplied source.
    if source is not None:
        return read(source.absolute() / file, limit)
    with event('download'), tempfile.TemporaryDirectory(dir=ROOT) as tmp:
        dest = Path(tmp) / 'response'
        result = subprocess.run(['/usr/bin/curl', '-q', '--fail', '--silent', '--proto', '=https',
                                 '--max-time', '45', '--connect-timeout', '10', '--max-filesize', str(limit),
                                 '--output', dest, '--write-out', '%{http_code}', RAW + ref + '/' + file],
                                cwd=tmp, env={'PATH': '/usr/bin:/bin'}, capture_output=True, timeout=50,
                                preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit)))
        check(result.returncode == 0 and result.stdout == b'200', 'Release download failed')
        return read(dest, limit)


def image_download(manifest, key, dest):
    """The only permitted redirect is GitHub's HTTPS release asset origin."""
    image = manifest['images'][key]
    version(manifest['version'])
    name = key + '-' + manifest['platform'].replace('/', '-') + '.tar.gz'
    url = 'https://github.com/' + REPO + '/releases/download/v' + manifest['version'] + '/' + name
    limit = 512 << 20
    for hop in range(2):
        check(not re.search(r'[\x00-\x20"\\\x7f]', url), 'Malformed asset URL')
        result = subprocess.run(['/usr/bin/curl', '-q', '--silent', '--fail', '--proto', '=https',
                                 '--connect-timeout', '12', '--max-time', '360', '--max-filesize', str(limit),
                                 '--output', dest, '--write-out', '%{http_code} %{redirect_url}', '--config', '-'],
                                input='url = "' + url + '"\n', env={'PATH': '/usr/bin:/bin'}, cwd=dest.parent,
                                preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit)),
                                timeout=365, capture_output=True, text=True)
        check(result.returncode == 0, 'Unable to download the release image')
        code, _, location = result.stdout.partition(' ')
        if code == '200':
            sha = hashlib.sha256()
            with dest.open('rb') as stream:
                for chunk in iter(lambda: stream.read(1 << 20), b''):
                    sha.update(chunk)
            check(sha.hexdigest() == image['checksum'], 'Changed image archive')
            return
        parts = urlsplit(location)
        check(hop == 0 and code == '302' and parts.scheme == 'https'
              and parts.netloc == 'release-assets.githubusercontent.com'
              and parts.path.startswith('/github-production-release-asset/') and not parts.fragment,
              'Refusing unexpected release redirect')
        url = location
    raise ValueError('Release image missing')


def cli_metadata(path, signed, platform):
    artifact = signed['platforms'][platform]
    raw = read(path)
    check(len(raw) == artifact['size'] and digest(raw) == artifact['sha256'], 'Damaged project command')
    with zipfile.ZipFile(path) as archive:
        entry = archive.getinfo('release.json')
        check(entry.file_size <= MAX_CLI, 'Invalid project manifest')
        manifest = json.loads(archive.read(entry))
    check(manifest['version'] == signed['version'] and manifest['platform'] == platform
          and set(manifest['images']) == set(IMAGES), 'Release metadata mismatch')
    for key, img in manifest['images'].items():
        check(img['platform'] == platform and img['id'] == artifact['images'][key]['id']
              and re.fullmatch('sha256:[0-9a-f]{64}', img['id']), 'Wrong container identity')
    return manifest


def release(folder, platform):
    directory(folder)
    signed = verify(read(folder / 'channel.json', 131072))
    check(folder.name == signed['version'], 'Unexpected release directory')
    cli = folder / COMMAND
    manifest = cli_metadata(cli, signed, platform)
    check(os.access(cli, os.X_OK), 'Installed command is not executable')
    return cli, manifest


def installed(store):
    entries = [i for i in store.iterdir() if not i.name.startswith('.')]
    return sorted(entries, key=lambda p: version(p.name), reverse=True)


def stage(source, store, platform, kits, adopt=False):
    content = fetch(source, 'main', 'channel.json', 131072)
    data = verify(content)
    ver = data['version']
    if kits:
        current = kits[0].name
        check(version(ver) >= version(current), 'Refusing an older channel. Use rollback within a project.')
        if ver == current:
            check(read(kits[0] / 'channel.json') == content, 'Release version already has a different identity')
            result = release(kits[0], platform)
            if adopt:
                adoption(*result)
            return result
    name = 'cli/' + platform.replace('/', '-') + '/' + COMMAND
    payload = fetch(source, data['tag'], name, MAX_CLI)
    with tempfile.TemporaryDirectory(dir=store, prefix='.install-') as draft:
        candidate = Path(draft) / 'kit'
        candidate.mkdir(mode=0o700)
        (candidate / 'channel.json').write_bytes(content)
        cli = candidate / COMMAND
        cli.write_bytes(payload)
        manifest = cli_metadata(cli, data, platform)
        if adopt:
            adoption(cli, manifest)
        cli.chmod(0o700)
        check(not os.path.lexists(store / ver), 'Release destination changed')
        candidate.rename(store / ver)
    return release(store / ver, platform)


def tool(name):
    found = shutil.which(name)
    check(found and Path(found).is_absolute(), 'Install ' + name + ' on PATH')
    return str(Path(found).resolve(strict=True))


class Engine:
    def __init__(self):
        self.docker = tool('docker')
        self.env = {k: os.environ[k] for k in ('HOME', 'PATH', 'DOCKER_CONFIG', 'DOCKER_CONTEXT',
                                               'XDG_RUNTIME_DIR', 'TMPDIR') if k in os.environ}
        host = os.environ.get('DOCKER_HOST') or self.run('context', 'inspect', '--format', '{{.Endpoints.docker.Host}}')
        check(host.startswith('unix:///'), 'Select a local Docker engine using a Unix socket')
        self.env.pop('DOCKER_CONTEXT', None)
        self.env['DOCKER_HOST'] = host
        self.platform = self.run('version', '--format', '{{.Server.Os}}/{{.Server.Arch}}')
        check(self.platform in PLATFORMS, 'Use Docker with Linux ARM64 or AMD64')
        self.run('compose', 'version')

    def run(self, *args, optional=False):
        result = subprocess.run([self.docker, *args], env=self.env, cwd=ROOT, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL if args[0] == 'pull' else subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=480 if args[0] in ('pull', 'load') else 30, text=True)
        if optional and result.returncode:
            return ''
        check(result.returncode == 0, 'Docker ' + args[0] + ' failed. Check the local engine and registry.')
        return (result.stdout or '').strip() if args[0] != 'pull' else 'pulled'

    def ensure(self, manifest, keys):
        for key in keys:
            image = manifest['images'][key]
            def identity(ref):
                return self.run('image', 'inspect', '--format', '{{.Id}} {{.Os}}/{{.Architecture}}', ref, optional=True)
            expected = image['id'] + ' ' + self.platform
            tag = image['image']
            actual = identity(tag)
            if not actual:
                ref = REGISTRY + '/' + IMAGES[key] + '@' + image['id']
                with event('pull-' + key):
                    print('Loading', key, 'for', self.platform, flush=True, file=sys.stderr)
                    if self.run('pull', '--platform', self.platform, ref, optional=True):
                        check(identity(ref) == expected, 'Unexpected registry image')
                        check(not identity(tag), 'Image tag changed during pull')
                        self.run('tag', ref, tag)
                    else:
                        check(REGISTRY == 'ghcr.io/ignibyte', 'Local registry pull failed')
                        with event('release-image'), tempfile.TemporaryDirectory(dir=ROOT) as tmp:
                            bundle = Path(tmp) / 'image.tar.gz'
                            image_download(manifest, key, bundle)
                            check(not identity(tag), 'Image tag changed during download')
                            self.run('load', '--input', str(bundle))
                    actual = identity(tag)
            check(actual == expected, 'Preserving conflicting local image. Verify your Docker store.')


def adoption(cli, manifest):
    previous = ROOT.parent / 'releases' / (manifest['version'] + '-' + digest(read(cli))[:16]) / COMMAND
    check(LINK.is_symlink() and os.readlink(LINK) == str(previous) and read(previous) == read(cli),
          'Only the identical signed offline release can be adopted. Keep the previous kit.')
    directory(previous.parent)
    return previous


def activate(cli, manifest, adopt):
    dest = ROOT / COMMAND
    if os.path.lexists(dest):
        check(read(dest) == read(HERE) and os.access(dest, os.X_OK), 'Existing launcher differs. Keep its verified copy.')
    else:
        with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
            draft = Path(tmp) / COMMAND
            draft.write_bytes(read(HERE))
            draft.chmod(0o700)
            os.link(draft, dest)
    if os.path.lexists(LINK):
        if LINK.is_symlink() and os.readlink(LINK) == str(dest):
            return
        check(adopt, 'Preserving the existing command at ' + str(LINK))
        with tempfile.TemporaryDirectory(dir=BIN) as tmp:
            new = Path(tmp) / COMMAND
            new.symlink_to(dest)
            previous = adoption(cli, manifest)
            os.replace(new, LINK)
            print('Retained offline launcher at', previous, flush=True)
    else:
        LINK.symlink_to(dest)


def selected(store, kits, platform, action):
    check(kits, 'No installed release for this architecture')
    path = Path.cwd() / 'scorchkit.lock'
    if action in ('init', '--help', '-h') or (action == '--version' and not path.exists()):
        return release(kits[0], platform)
    lock = json.loads(read(path))
    current = lock['version']
    version(current)
    check(store / current in kits, 'Missing project version. Restore the matching release.')
    active = release(store / current, platform)
    check(lock == active[1], 'Changed project lock. Restore the matching release.')
    if action not in ('upgrade', 'rollback'):
        return active
    # Remember the actual predecessor, including skipped versions. The entry only
    # takes effect when the project command successfully switches the lock.
    target = kits[0].name if action == 'upgrade' else current
    identity = read(Path.cwd() / '.local/identity.json', 4096)
    name = digest(os.fsencode(Path.cwd()) + b'\0' + identity + b'\0' + target.encode())
    folder = directory(ROOT / 'rollbacks', True)
    marker = folder / name
    if action == 'rollback':
        check(os.path.lexists(marker), 'No recorded upgrade for this project version')
        previous = read(marker, 32).decode()
        check(version(previous) < version(current) and store / previous in kits, 'Restore the prior signed release')
        return release(store / previous, platform)
    result = release(kits[0], platform)
    if current != target:
        with tempfile.TemporaryDirectory(dir=folder) as tmp:
            draft = Path(tmp) / 'previous'
            draft.write_text(current)
            os.replace(draft, marker)
    return result


def options_for_create(args):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('name')
    parser.add_argument('--source', type=Path, help='verified local release directory')
    parser.add_argument('--no-launch', action='store_true', help='stop after the project health check')
    parser.add_argument('--adopt', action='store_true', help='switch a matching offline command to signed updates')
    parser.add_argument('--platform', choices=PLATFORMS, help='first install only, requires working emulation')
    return parser.parse_args(args)


def bootstrap(options, engine, store, kits):
    check(re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9 ._-]{0,62}', options.name) and options.name == options.name.strip(),
          'Choose a simple project name')
    project = Path.cwd() / options.name
    check(not os.path.lexists(project), 'Destination already exists. No project changed.')
    omp = tool('omp')
    tool('tmux')
    check(not {'scorchkit-inventory', 'scorchkit-reader'}.intersection(Path(omp).parts), 'Install native OMP')
    conflict = os.path.lexists(LINK) and not (LINK.is_symlink() and os.readlink(LINK) == str(ROOT / COMMAND))
    check(not conflict or options.adopt, 'Preserving existing command. See --adopt for the identical offline kit.')
    if os.path.lexists(ROOT / COMMAND):
        check(read(ROOT / COMMAND) == read(HERE) and os.access(ROOT / COMMAND, os.X_OK),
              'Existing launcher differs. Use the installed command to update.')
    with event('bootstrap'):
        cli, manifest = stage(options.source, store, engine.platform, kits, adopt=conflict)
        engine.ensure(manifest, ('runtime', 'database'))
        if not os.path.lexists(ROOT / 'platform'):
            with (ROOT / 'platform').open('x') as output:
                output.write(engine.platform)
        activate(cli, manifest, options.adopt)
        os.environ['PATH'] = str(BIN) + ':' + os.environ['PATH']
        subprocess.run([cli, 'init', options.name], check=True, timeout=35)
    return cli, project, None if options.no_launch else omp


def main():
    os.umask(0o077)
    check(sys.version_info >= (3, 9), 'Use system Python 3.9 or newer')
    check(os.access('/usr/bin/openssl', os.X_OK) and os.access('/usr/bin/curl', os.X_OK), 'Install OpenSSL and curl')
    # npx prepends package-local executables. Select tools from the host instead.
    os.environ['PATH'] = ':'.join(x for x in os.get_exec_path() if x.startswith('/') and 'node_modules' not in Path(x).parts)
    directory(HOME)
    for folder in (HOME / '.local', BIN, HOME / '.local/share', ROOT.parent, ROOT):
        directory(folder, True)
    args = sys.argv[1:] or ['--help']
    creating = HERE.name != COMMAND
    options = options_for_create(args) if creating else None
    with exclusive(), event('create' if creating else 'command'):
        engine = Engine()
        platform = ROOT / 'platform'
        if os.path.lexists(platform):
            bound = read(platform, 32).decode()
            check(bound in PLATFORMS and (not creating or options.platform in (None, bound)),
                  'Keep the original Docker platform')
            engine.platform = bound
        else:
            check(creating, 'Missing installed platform. Restore your channel directory.')
            engine.platform = options.platform or engine.platform
        store = directory(ROOT / engine.platform.replace('/', '-'), True)
        kits = installed(store)
        if creating:
            cli, project, omp = bootstrap(options, engine, store, kits)
        elif args[0] == 'update':
            parser = argparse.ArgumentParser(prog=COMMAND + ' update')
            parser.add_argument('--source', type=Path)
            with event('update'):
                _, manifest = stage(parser.parse_args(args[1:]).source, store, engine.platform, kits)
                print('Ready for new projects:', manifest['version'], 'Existing projects retain their versions.')
            return
        else:
            cli, manifest = selected(store, kits, engine.platform, args[0])
            if args[0] in ('upgrade', 'rollback'):
                subprocess.run([cli, *args], check=True, timeout=90)
                return
            if args[0] in ('--help', '-h'):
                print('Use scorchkit-project update to stage the latest signed kit.', flush=True)
            if args[0] == 'up':
                engine.ensure(manifest, ('runtime', 'database'))
            if args[0] in ('report', 'test-report'):
                engine.ensure(manifest, ('builder',))
    if not creating:
        os.execv(cli, [str(cli), *args])
    print('Project created at', project, flush=True)
    if str(BIN) not in os.get_exec_path()[1:]:
        print('For future shells run export PATH="$HOME/.local/bin:$PATH"', flush=True)
    os.chdir(project)
    try:
        with event('start'):
            for command in ('up', 'doctor'):
                subprocess.run([cli, command], check=True, timeout=420)
        if omp:
            os.execv(omp, ['omp'])
    except (OSError, ValueError, subprocess.SubprocessError):
        print('Your project was kept. After resolving the error, run\n'
              'export PATH="$HOME/.local/bin:$PATH"\ncd ' + shlex.quote(str(project)) +
              ' && scorchkit-project up && scorchkit-project doctor' + (' && omp' if omp else ''), file=sys.stderr)
        raise


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, TypeError, AttributeError, KeyError, subprocess.SubprocessError, zipfile.BadZipFile) as exc:
        sys.exit('ScorchKit stopped. ' + (str(exc) if type(exc) is ValueError else
                 'Check the signed kit, local tools, permissions and project folder.'))
