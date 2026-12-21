"""Public Mac + Linux guest acceptance checks. Uses no model credentials or synthetic replies."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import uuid

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
HOME = Path.home()
ENV = dict(PATH=f"{HOME}/.local/bin:/usr/bin:/bin", HOME=str(HOME), LANG="en_US.UTF-8",
           TERM="xterm-256color", TMPDIR="/private/tmp")


def require(ok, why):
    if not ok:
        raise RuntimeError(why)


def run(*cmd, ok=True, env=ENV, timeout=100):
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                          cwd=REPO, env=env, timeout=timeout)
    require((proc.returncode == 0) == ok, f"{cmd[0]} unexpected status {proc.returncode}: {proc.stderr[:160]}")
    return proc.stdout if ok else proc.stderr


def terminal(folder, first, offline=False):
    session = ['tmux', '-L', 'inventory-' + uuid.uuid4().hex]
    env = dict(ENV, PATH=str(folder) + ':' + ENV['PATH'])
    run(*session, 'new-session', '-d', '-x', '120', '-y', '30', '-s', 'inventory',
        '/bin/zsh', '-f', '-c', 'exec omp --offline' if offline else 'exec omp', env=env)
    try:
        prompted = False
        for _ in range(60):
            view = run(*session, 'capture-pane', '-pt', 'inventory')
            if '[y/N]' in view and not prompted:
                require(not offline and 'Blackfrost' in view and 'Keychain' in view and first['citation'] in view,
                        'wrong sharing preview')
                run(*session, 'send-keys', '-t', 'inventory', 'Enter')
                prompted = True
            if 'offline' in view and first['citation'][:12] in view:
                if 'no provider' in view:
                    break
            time.sleep(.25)
        require(prompted != offline, 'interactive consent did not match the startup mode')
        require(all(text in view for text in ['ScorchKit', first['commit'][:10], 'offline',
                                               first['citation'][:12], 'DeepSeek', 'entries']),
                'native OMP did not display the current guest record and provider status')
        run(*session, 'send-keys', '-t', 'inventory', '/quit', 'Enter')
        for _ in range(50):
            if subprocess.run(session + ['has-session'], env=env, capture_output=True).returncode:
                return
            time.sleep(.1)
        raise RuntimeError('native OMP did not shut down')
    finally:
        subprocess.run(session + ['kill-server'], env=env, capture_output=True, timeout=6)


def clean_install():
    # Isolate the user profile and all journals. Only the already running Lima
    # guest and its transport are shared with this Mac account.
    with tempfile.TemporaryDirectory(dir='/private/tmp', prefix='si.') as tmp:
        home = Path(tmp)
        binary = home / '.local/bin'
        runtime = home / '.local/share/omp-chat/omp'
        binary.mkdir(parents=True)
        runtime.parent.mkdir(parents=True)
        shutil.copy2(HOME / '.local/bin/limactl', binary / 'limactl')
        (home / '.lima').symlink_to(HOME / '.lima')
        env = dict(ENV, HOME=tmp, PATH=f'{binary}:/usr/bin:/bin')
        install = [sys.executable, '-I', HERE / 'install.py']
        login = ['/bin/zsh', '-lic', 'exec "$@"', 'login']
        run(*install, 'activate', env=env, ok=False)
        require(not (binary / 'omp').is_symlink(), 'activated without OMP')
        shutil.copy2(HOME / '.local/share/omp-chat/omp', runtime)
        (binary / 'scorchkit').write_text('keep')
        run(*install, 'activate', env=env, ok=False)
        require((binary / 'scorchkit').read_text() == 'keep' and not (binary / 'omp').is_symlink(),
                'overwrote an unrelated command')
        (binary / 'scorchkit').unlink()
        hidden = run(*install, 'activate', env=dict(env, PATH='/usr/bin:/bin'), ok=False)
        require('PATH' in hidden and not (binary / 'omp').is_symlink(), 'accepted a hidden command')
        reader = home / '.local/share/scorchkit-reader'
        reader.mkdir(mode=0o700)
        with (reader / 'install.lock').open('x') as lock:
            os.fchmod(lock.fileno(), 0o600)
            fcntl.flock(lock, fcntl.LOCK_EX)
            run(*install, 'activate', env=env, ok=False)
            require(not (binary / 'omp').is_symlink(), 'switched during reader installation')
        run(*install, 'activate', env=env)
        require('OMP 19.8.4' in run(*login, 'omp', '--check', env=env), 'fresh startup failed')
        status = json.loads(run(*login, 'scorchkit', env=env))
        require(not status['opinions'] and status == json.loads(run(*login, 'omp', '--status', env=env)),
                'fresh profile inherited opinions or has inconsistent commands')
        run(*install, 'activate', env=env, ok=False)
        target = os.readlink(binary / 'omp')
        (binary / 'omp').unlink()
        (binary / 'omp').symlink_to('unrelated')
        run(*install, 'rollback', env=env, ok=False)
        require(os.readlink(binary / 'omp') == 'unrelated' and (binary / 'scorchkit').is_symlink(),
                'changed commands during a conflicting rollback')
        (binary / 'omp').unlink()
        (binary / 'omp').symlink_to(target)
        (binary / 'omp-inventory').unlink()  # a rollback interrupted between two links
        run(*install, 'rollback', env=env)
        require(list(binary.iterdir()) == [binary / 'limactl'], 'incomplete clean-home rollback')
        previous = Path(target)
        (binary / 'omp-inventory').symlink_to(previous)
        run(*install, 'activate', env=env)
        require(status == json.loads(run(*login, 'omp', '--status', env=env)), 'reinstall lost the review')
        previous.rename(previous.with_name('held'))
        run(*install, 'rollback', env=env, ok=False)
        require((binary / 'omp').is_file(), 'rollback published a missing target')
        previous.with_name('held').rename(previous)
        run(*install, 'rollback', env=env)
        require((binary / 'omp-inventory').samefile(previous), 'previous shortcut not restored')
        print('Clean home, real guest, command conflicts, interruption, rollback and reinstall passed.')


def main():
    clean_install()
    reader = HOME / '.local/share/scorchkit-reader/current/omp'
    baseline = run(reader, '--check')
    old_project = run(reader, 'status')
    stage = Path(run(sys.executable, '-I', HERE / 'stage.py').strip())
    require(stage.parent == HOME / '.local/share/scorchkit-inventory'
            and stage.name.startswith('candidate-'), 'unsafe staging directory')
    app = stage / 'omp'
    try:
        # Select the candidate only inside a fresh login shell. No user dotfiles
        # or model credentials are needed to identify the guest and prior report.
        login = ['/bin/zsh', '-flc', 'export PATH="$1:$HOME/.local/bin:/usr/bin:/bin"; '
                 'shift; exec "$@"', 'inventory', stage]
        require(run(*login, 'scorchkit', '--version').strip() == 'scorchkit 3.0.0 (Linux guest, inventory only)',
                'wrong guest engine')
        require(run(*login, 'scorchkit-reader', '--check') == baseline and
                run(*login, 'scorchkit-reader', 'status') == old_project, 'saved reader not preserved')
        require('unrecognized arguments' in run(*login, 'scorchkit', '--ask', 'Count', ok=False),
                'status command accepted a model request')
        for name, path in [('console', 'apps/scorchkit-console/Cargo.lock'), ('root', 'Cargo.lock')]:
            raw = (REPO / path).read_bytes()
            names = re.findall(rb'^\[\[package\]\]\nname = "([^"]+)"', raw, re.M)
            status = json.loads(run(*login, 'omp', '--inventory', name, '--status'))
            require(json.loads(run(*login, 'scorchkit', '--inventory', name)) == status,
                    'guest command and manager have different observations')
            record = status['facts']
            digest = hashlib.sha256(raw).hexdigest()
            ref = hashlib.sha256(f'inventory/v1:cargo_lock:{digest}:{len(names)}'.encode()).hexdigest()
            require(len(names) == record['packages'] and len(set(names)) == record['distinct_names']
                    and record['citation'] == ref and record['lock_sha256'] == digest, 'inventory mismatch')
            print(name, len(names), len(set(names)), ref[:12])
        terminal(stage, record, offline=True)
        terminal(stage, record)
        for limit in ('0', '21'):
            require('--request-limit' in run(app, '--request-limit', limit, '--status', ok=False),
                    'invalid Blackfrost allowance accepted')
        require('manager reply' in run(app, '--request-limit', '1', '--ask',
                                       'What does this inventory establish?', ok=False),
                'missing provider must remain unavailable')
        with tempfile.TemporaryDirectory(dir='/private/tmp') as folder:
            path = Path(folder) / 'build.json'
            path.write_text(json.dumps(dict(verified=True, ignored='do-not-forward-' + uuid.uuid4().hex)))
            old = run(app, '--build', path, '--status')
            require('do-not-forward' not in old and json.loads(old)['facts']['build']['reported_commit'] is None,
                    'bad projection of missing build evidence')
            previous = json.loads(old)
            old_id = previous['approval']['blackfrost']
            for role in ('BUILD', 'AUDIT'):
                require('specialist unavailable' in run(app, '--build', path, '--review', role, ok=False),
                        'reviewer should report no answer without a provider')
            interrupted = json.loads(run(app, '--build', path, '--status'))
            results = interrupted['opinions']
            require(len(results) == 2 and len({v['session'] for v in results.values()}) == 2
                    and all(v['state'] == 'unavailable' and v['opinion'] is None for v in results.values()),
                    'reviewer failures did not survive a fresh process')
            require(previous['facts'] == interrupted['facts'], 'reviewer status changed the source')
            path.write_text(json.dumps(dict(verified=True, source=record['commit'])))
            updated = json.loads(run(app, '--build', path, '--status'))
            require(previous['case'] != updated['case'] and previous['inventory_run'] == updated['inventory_run']
                    and updated['facts']['build']['reported_commit'] == record['commit'],
                    'build source did not change case identity')
            require(updated['opinions'] == {}, 'other-source opinions leaked into the new record')
            different = json.loads(run(app, '--build', path, '--audit-model', 'alternate', '--status'))
            require(different['approval']['blackfrost'] != updated['approval']['blackfrost'],
                    'same approval for different recipients')
            for denied in [old_id, updated['approval']['codex'], different['approval']['blackfrost'], '']:
                require('review changed' in run(app, '--build', path, '--share', denied,
                                                '--ask', 'Check inventory', ok=False),
                        'a stale or incorrect approval was accepted')
            path.write_text('{"verified":true,"verified":false}')
            require('duplicate field' in run(app, '--build', path, '--status', ok=False), 'ambiguous record')
        target = stage / 'integrations/inventory/manager.md'
        target.chmod(0o600)
        target.write_text('changed')
        require('changed' in run(app, '--status', ok=False), 'changed role accepted')
    finally:
        shutil.rmtree(stage)
    require(run(reader, '--check') == baseline, 'reader installation changed')
    require(run(reader, 'status') == old_project, 'previous report changed')
    print('Two starts, unavailable provider, source binding, staged integrity and reader preservation passed.')


if __name__ == '__main__':
    main()
