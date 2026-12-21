"""Switch a prepared Mac between the inventory commands and the saved reader."""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time

HOME = Path.home()
BIN = HOME / '.local/bin'
BASE = HOME / '.local/share/scorchkit-inventory'
READER = BASE.parent / 'scorchkit-reader/current'
PLAN = BASE / 'switch.json'
ENV = dict(HOME=str(HOME), PATH='/usr/bin:/bin', LANG='en_US.UTF-8')


def require(condition, message):
    if not condition:
        raise SystemExit(message)


@contextmanager
def exclusive(path):
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        st = os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid() and st.st_nlink == 1
                and not st.st_mode & 0o077, 'Invalid installation lock.')
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


@contextmanager
def reader_lock():
    if os.path.lexists(READER.parent):
        info = READER.parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o077,
                'Unsafe saved reader directory.')
        with exclusive(READER.parent / 'install.lock'):
            yield
    else:
        yield


def check_path(names):
    for folder in os.get_exec_path():
        if folder == str(BIN):
            return
        require(os.path.isabs(folder) and not any(os.access(Path(folder) / n, os.X_OK) for n in names),
                'Put ~/.local/bin before conflicting commands on PATH.')
    raise SystemExit('Add ~/.local/bin to PATH before activation.')


def usable(targets):
    for name, target in targets.items():
        if target is not None:
            require(Path(target).is_file() and os.access(target, os.X_OK), f'Unavailable target for {name}.')


def audit(event, candidate):
    with (BASE / 'installation.log').open('a') as log:
        print(int(time.time()), event, candidate.name, file=log, flush=True)
        os.fsync(log.fileno())


def command(name):
    path = BIN / name
    if path.is_symlink():
        return os.readlink(path)
    require(not os.path.lexists(path), f'Preserving existing command {name}.')
    return None


def stage_path(path):
    return path.parent == BASE and re.fullmatch(r'candidate-[a-z0-9_]+', path.name)


def links(candidate, old):
    require(stage_path(candidate), 'Invalid inventory stage.')
    new = dict(omp=str(candidate / 'omp'), scorchkit=str(candidate / 'scorchkit'))
    new['omp-inventory'] = new['omp']
    if 'scorchkit-reader' in old:
        new['scorchkit-reader'] = str(READER / 'omp')
    require(new.keys() == old.keys(), 'Invalid switch record.')
    for name, target in old.items():
        if target is None:
            continue
        if name == 'omp-inventory':
            prior = Path(target)
            require(prior.name == 'omp' and stage_path(prior.parent), 'Preserving unrelated shortcut.')
        else:
            expected = READER / ('omp' if name == 'scorchkit-reader' else name)
            require(target == str(expected), f'Preserving unrelated command {name}.')
    return new


def apply(candidate, old, rollback):
    new = links(candidate, old)
    before, after = (new, old) if rollback else (old, new)
    usable(after)
    # Check the complete set before changing any link. A stopped switch may
    # already have put a subset of the links at their recorded destination.
    for name in before:
        require(command(name) in (before[name], after[name]), f'{name} changed. Leaving commands intact.')
    with tempfile.TemporaryDirectory(dir=BIN) as temp:
        for name, target in after.items():
            current = command(name)
            if current == target:
                continue
            require(current == before[name], f'{name} changed. Switch interrupted.')
            if target is None:
                (BIN / name).unlink()
            elif current is None:
                (BIN / name).symlink_to(target)
            else:
                link = Path(temp) / name
                link.symlink_to(target)
                os.replace(link, BIN / name)
    require(all(command(n) == v for n, v in after.items()), 'Switch verification failed.')
    usable(after)


def prepared(installed_build):
    cmd = [sys.executable, '-I', str(Path(__file__).with_name('stage.py'))]
    if installed_build:
        cmd.append('--installed-build')
    candidate = Path(subprocess.check_output(cmd, env=ENV, text=True, timeout=15).strip())
    require(stage_path(candidate), 'Unexpected staging path.')
    audit('checking', candidate)
    for name, option in [('scorchkit', '--version'), ('omp', '--check')]:
        subprocess.run([candidate / name, option], env=ENV, check=True, stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, timeout=105)
    return candidate


def select_omp(action):
    """Change only the prepared Mac's default OMP link, retaining the legacy commands."""
    require(PLAN.is_file() and not PLAN.is_symlink(), 'Expected an existing inventory installation.')
    saved = json.loads(PLAN.read_bytes())
    candidate = Path(saved['candidate'])
    targets = links(candidate, saved['old'])
    native = BASE.parent / 'omp-chat/omp'
    check_path(targets)
    usable(targets)
    for name, value in targets.items():
        if name != 'omp':
            require(command(name) == value, f'Preserving changed command {name}.')
    require(native.resolve() == native and native.is_file() and os.access(native, os.X_OK),
            'Native OMP is unavailable.')
    digest = hashlib.sha256()
    with native.open('rb') as source:
        for block in iter(lambda: source.read(1024 * 1024), b''):
            digest.update(block)
    require(digest.hexdigest() == 'cf46730001de879bbceafdfbd7f1d915bf09ba3be5df55bb8c8eee8b42687bc8',
            'Expected the verified OMP 19.8.4 runtime.')
    target = str(native) if action == 'native' else targets['omp']
    with exclusive(BASE / 'session.lock'), tempfile.TemporaryDirectory(dir=BIN) as temp:
        current = command('omp')
        require(current in (str(native), targets['omp']), 'Preserving changed omp command.')
        if current != target:
            audit(action + '-requested', candidate)
            link = Path(temp) / 'omp'
            link.symlink_to(target)
            require(command('omp') == current, 'Preserving changed omp command.')
            os.replace(link, BIN / 'omp')
            require(command('omp') == target, 'Switch verification failed.')
            audit(action + '-complete', candidate)
    print('Selected', action, 'for omp. The inventory launcher remains available as omp-inventory.')


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['activate', 'rollback', 'native', 'inventory'])
    parser.add_argument('--installed-build', action='store_true', help='include the existing local build by default')
    args = parser.parse_args()
    for path in (HOME, HOME / '.local', BIN, BASE.parent, BASE):
        if path == BASE:
            path.mkdir(mode=0o700, exist_ok=True)
        info = path.lstat()
        require(stat.S_ISDIR(info.st_mode) and path == path.resolve() and info.st_uid == os.getuid()
                and not info.st_mode & (0o077 if path == BASE else 0o022), 'Unsafe installation folder.')
    with exclusive(BASE / 'install.lock'), reader_lock():
        if args.action in ('native', 'inventory'):
            require(not args.installed_build, 'Use --installed-build with activate only.')
            return select_omp(args.action)
        rollback = args.action == 'rollback'
        if rollback:
            require(not args.installed_build and PLAN.is_file() and not PLAN.is_symlink(),
                    'Rollback needs an existing switch record and no options.')
            saved = json.loads(PLAN.read_bytes())
            candidate, old = Path(saved['candidate']), saved['old']
            links(candidate, old)
        else:
            require(not os.path.lexists(PLAN), 'Already switched. Roll back before activating another build.')
            candidate = prepared(args.installed_build)
            old = {name: command(name) for name in ['omp', 'scorchkit', 'omp-inventory']}
            if (READER / 'omp').is_file():
                old['scorchkit-reader'] = command('scorchkit-reader')
            new = links(candidate, old)
            usable(old)
            usable(new)
            check_path(new)
        with exclusive(BASE / 'session.lock'):
            if not rollback:
                with tempfile.NamedTemporaryFile(dir=BASE, mode='w', delete=False) as temp:
                    json.dump(dict(candidate=str(candidate), old=old), temp)
                    temp.flush()
                    os.fsync(temp.fileno())
                os.replace(temp.name, PLAN)
            audit(args.action + '-requested', candidate)
            apply(candidate, old, rollback)
            audit(args.action + '-complete', candidate)
            if rollback:
                PLAN.unlink()
    print('Previous commands restored.' if rollback else 'Inventory commands active.', candidate.name)


if __name__ == '__main__':
    try:
        main()
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError) as exc:
        sys.exit('Switch incomplete. Check the guest, close active reviews and inspect the installation record. '
                 + type(exc).__name__)
