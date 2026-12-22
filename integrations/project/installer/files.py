"""Owned project files, distribution data and atomic local writes."""
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tempfile
import time
import uuid
import zipfile

CLI = Path(sys.argv[0]).resolve(strict=True)
ROOT = Path.cwd()
LOCAL = ROOT / '.local'
LIMIT = 1024 * 1024
NAME = re.compile('[a-zA-Z0-9][a-zA-Z0-9 ._-]{0,62}')
MODEL_GUIDE = '.agents/skills/scorchkit-model-setup'
# Exact unmodified model preferences shipped with kit 1.0.0.
ORIGINAL_PREFERENCES = '71bd619cfd5b3c4158c7592bd0488ef635c7ebf34ac2a60a85a84aadcf9b8e5d'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def encode(data):
    return json.dumps(data, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def folder(path, create=False):
    if create:
        path.mkdir(mode=0o700, parents=False, exist_ok=True)
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
            and not info.st_mode & 0o022 and path.resolve() == path, 'Untrusted project directory')
    return path


def child(root, name, create=False):
    path = Path(name)
    require(not path.is_absolute() and '..' not in path.parts and path.name, 'Invalid project path')
    for component in path.parts[:-1]:
        root = folder(root / component, create)
    return root / path.name


def read(path, limit=LIMIT):
    require(path.parent.resolve(strict=True) == path.parent, 'Use a physical input path')
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as f:
        info = os.fstat(f.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_size <= limit, 'Expected a bounded file')
        data = f.read(limit + 1)
        require(len(data) <= limit, 'File too large')
        return data


def write(path, data, exclusive=False):
    folder(path.parent)
    fd, temp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if exclusive:
            os.link(temp, path)
        else:
            require(not path.is_symlink(), 'Refusing a symbolic link')
            os.replace(temp, path)
    finally:
        Path(temp).unlink(missing_ok=True)


def audit(action, state):
    fd = os.open(LOCAL / 'activity.ndjson', os.O_WRONLY | os.O_CREAT | os.O_APPEND |
                 os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    with os.fdopen(fd, 'ab') as out:
        st = os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == os.getuid()
                and not st.st_mode & 0o077, 'Invalid project audit log')
        out.write(encode(dict(time=int(time.time()), action=action, state=state)) + b'\n')


with zipfile.ZipFile(CLI) as package:
    RELEASE = json.loads(package.read('release.json'))
    TEMPLATE = {p[9:]: package.read(p) for p in package.namelist() if p.startswith('template/')}


def lock_bytes():
    return encode(RELEASE) + b'\n'


def new_project(destination):
    dest = destination.absolute()
    require(NAME.fullmatch(dest.name) and dest.name.strip() == dest.name, 'Use a simple project name')
    require(not os.path.lexists(dest), 'Destination already exists. No files changed.')
    require(dest.parent == dest.parent.resolve(strict=True), 'Use the physical project directory')
    with tempfile.TemporaryDirectory(dir=dest.parent) as temp:
        root = folder(Path(temp) / 'new', True)
        for name, data in TEMPLATE.items():
            if name == 'scorchkit.toml':
                data = data.replace(b'@NAME@', dest.name.encode())
            write(child(root, name, True), data, exclusive=True)
        for directory in ('reports/exports', 'workspace/notes', 'workspace/decisions',
                          'workspace/plans', 'modules/inventory', 'modules/reporting'):
            write(child(root, directory + '/.gitkeep', True), b'', exclusive=True)
        write(root / 'scorchkit.lock', lock_bytes(), exclusive=True)
        require(not os.path.lexists(dest), 'Destination appeared during initialization')
        root.rename(dest)
    return {'project': dest.name, 'version': RELEASE['version'], 'next': 'scorchkit-project up'}


def verify(manifest, resuming=False):
    # The installed kit defines every path that can be replaced during an upgrade.
    require(set(manifest['managed']) == set(RELEASE['managed']),
            'Incompatible template layout. Keep this kit and migrate explicitly.')
    for name, expected in manifest['managed'].items():
        actual = digest(read(child(ROOT, name)))
        require(actual == expected or resuming and actual == RELEASE['managed'][name],
                'Managed file changed: ' + name)


def add_model_guide(dest):
    # The entire skill belongs to the operator after installation.
    with tempfile.TemporaryDirectory(dir=dest.parent) as temp:
        draft = folder(Path(temp) / 'guide', True)
        for name, data in TEMPLATE.items():
            if name.startswith(MODEL_GUIDE + '/'):
                write(child(draft, name.removeprefix(MODEL_GUIDE + '/'), True), data, True)
        require(not os.path.lexists(dest), 'A local model skill appeared during upgrade')
        draft.rename(dest)


PENDING = LOCAL / 'kit-transition.json'


def transition(old, action):
    if not os.path.lexists(PENDING):
        verify(old)
        return old
    require(action in ('upgrade', 'rollback'), 'Interrupted update. Retry the original command with the target kit.')
    info = PENDING.lstat()
    require(info.st_uid == os.getuid() and not info.st_mode & 0o077 and info.st_nlink == 1,
            'Keep the original private update journal')
    saved = json.loads(read(PENDING))
    require(saved['identity'] == digest(read(LOCAL / 'identity.json')) and saved['action'] == action
            and saved['target'] == digest(lock_bytes())
            and old in (saved['previous'], RELEASE), 'Retry with the recorded target kit and operation')
    verify(saved['previous'], resuming=True)
    return saved['previous']


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def update(old, rollback):
    current = tuple(map(int, old['version'].split('.')))
    target = tuple(map(int, RELEASE['version'].split('.')))
    # Earlier kits shipped only ARM64. Preserve the original database platform.
    require(old.get('platform', 'linux/arm64') == RELEASE['platform'],
            'Keep the original architecture or restore a verified snapshot into a new project')
    if current == target:
        require(old == RELEASE, 'Conflicting release identity')
        return {'version': RELEASE['version'], 'changed': False}
    require((target < current) == rollback, 'Choose upgrade or rollback with the matching kit')
    guide = None if rollback else child(ROOT, MODEL_GUIDE)
    if guide and os.path.lexists(guide):
        folder(guide)
        guide = None
    # Loading images may take minutes. Refuse intervening edits before journaling.
    lock = ROOT / 'scorchkit.lock'
    initial_lock = read(lock)
    resuming = os.path.lexists(PENDING)
    require(transition(json.loads(initial_lock), 'rollback' if rollback else 'upgrade') == old,
            'Release changed during preflight')
    previous = []
    # Keep the predecessor and target outside the managed layout. The database stays in place.
    size = sum(len(TEMPLATE[name]) for name in RELEASE['managed']) + len(lock_bytes())
    require(shutil.disk_usage(ROOT).free > 2 * size + LIMIT, 'Insufficient space. Preserve the prior kit and project.')
    if not resuming:
        write(PENDING, encode(dict(previous=old, target=digest(lock_bytes()),
                                   identity=digest(read(LOCAL / 'identity.json')),
                                   action='rollback' if rollback else 'upgrade')))
        sync_directory(LOCAL)

    def replace(path, original, updated):
        if original != updated:
            write(path, updated)
            previous.append((path, original, updated))

    try:
        for name in RELEASE['managed']:
            path = child(ROOT, name)
            current_bytes = read(path)
            require(digest(current_bytes) == old['managed'][name] or resuming and current_bytes == TEMPLATE[name],
                    'Managed file changed: ' + name)
            replace(path, current_bytes, TEMPLATE[name])
        if not rollback and old['version'] == '1.0.0' and os.path.lexists(ROOT / 'config'):
            preferences = child(ROOT, 'config/models.toml')
            if (not preferences.is_symlink() and preferences.is_file()
                    and preferences.stat().st_size <= LIMIT):
                data = read(preferences)
                if digest(data) == ORIGINAL_PREFERENCES:
                    replace(preferences, data, TEMPLATE['config/models.toml'])
        require(read(lock) == initial_lock, 'Release changed during upgrade')
        replace(lock, initial_lock, lock_bytes())
        if guide:
            add_model_guide(guide)
        verify(RELEASE)
        require(read(lock) == lock_bytes(), 'Release changed during upgrade')
        for parent in {path.parent for path, _, _ in previous}:
            sync_directory(parent)
        PENDING.unlink()
    except BaseException:
        failed = []
        for path, original, updated in reversed(previous):
            try:
                require(read(path) == updated, 'Preserve intervening managed changes')
                write(path, original)
            except (OSError, ValueError):
                failed.append(str(path.relative_to(ROOT)))
        require(not failed, 'Incomplete recovery. Restore from backup: ' + ', '.join(failed))
        raise
    sync_directory(LOCAL)
    return {'version': RELEASE['version'], 'previous': old['version'], 'changed': True, 'next': 'scorchkit-project up'}


@contextmanager
def project(action):
    folder(ROOT)
    require((ROOT / 'scorchkit.lock').is_file(), 'Run from a ScorchKit project root')
    folder(LOCAL, True)
    require(not LOCAL.stat().st_mode & 0o077, 'Make .local private')
    with os.fdopen(os.open(LOCAL / 'lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW |
                           os.O_NONBLOCK, 0o600), 'rb+') as lock:
        require(stat.S_ISREG(os.fstat(lock.fileno()).st_mode), 'Invalid lock')
        # Some clients start several read-only discovery sessions at once.
        read_only = action in ('capabilities', 'defense-mcp', 'managed-request')
        mode = fcntl.LOCK_SH if read_only else fcntl.LOCK_EX
        deadline = time.monotonic() + (5 if read_only or action.startswith('defense-') else 0)
        while True:
            try:
                fcntl.flock(lock, mode | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    audit(action, 'failed')
                    raise ValueError('Project busy. Check current status before retrying.') from None
                time.sleep(0.05)
        audit(action, 'requested')
        try:
            manifest = json.loads(read(ROOT / 'scorchkit.lock'))
            manifest = transition(manifest, action)
            if action not in ('upgrade', 'rollback', 'preflight'):
                require(manifest == RELEASE, 'Use the matching project kit or explicitly upgrade')
            ident = LOCAL / 'identity.json'
            if not ident.exists() and action == 'up':
                require(not os.path.lexists(child(ROOT, '.scorchkit/storage.json')) and
                        not os.path.lexists(LOCAL / 'context.json'), 'Missing original project identity')
                write(ident, encode(dict(uid=uuid.uuid4().hex, root=digest(os.fsencode(ROOT)))), True)
            require(ident.is_file(), 'Run scorchkit-project up first')
            info = json.loads(read(ident))
            require(info['root'] == digest(os.fsencode(ROOT)) and re.fullmatch('[0-9a-f]{32}', info['uid']),
                    'This private state belongs to another path. Restore a snapshot in a new project.')
            yield manifest, info['uid']
        except BaseException:
            audit(action, 'failed')
            raise
        else:
            audit(action, 'complete')
