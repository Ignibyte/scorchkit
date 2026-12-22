"""Exercise retained worker evidence across a real 1.3.16 upgrade in a disposable project."""
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile

from acceptance import CLI, EXAMPLE, Installation, check


def exercise(test, previous):
    folder = test.root / 'Previous'

    def old(*args):
        return test.run(folder, *args, executable=previous)

    def current(*args):
        return test.run(folder, *args)

    def release():
        return json.loads((folder / 'scorchkit.lock').read_bytes())

    test.created.append(folder)
    created = test.run(test.root, 'create', folder.name, executable=previous)
    check(created['version'] == '1.3.16', 'Supply the original 1.3.16 kit')
    original = release()['worker']
    auth = ['--authority', '.local/manager.json']
    approval = old('managed', 'example')['approval']
    old('managed', 'example', '--approval', approval)
    head = old('managed', 'brief', *auth)['brief']['head']
    step = secrets.token_hex(16)
    result = old('managed', 'step', *auth, '--parent', head, '--request-id', step, '--question', 'inventory',
                 '--allow', 'inventory_scan', '--format', 'cyclone_dx', '--input', EXAMPLE / 'fixtures/inventory.json')
    reply = dict(kind='submit', question='inventory', worker=step, citation=result['result']['citation'])
    path = folder / '.local/reply.json'
    path.write_text(json.dumps(reply))
    old('managed', 'act', path, *auth, '--request-id', secrets.token_hex(16))
    observed = old('managed', 'brief', *auth)['brief']['observed']
    check(len(observed) == 1 and observed[0]['image'] == original, 'Missing original observation')
    package = ('defense-run', 'worker_inventory', '--allow', 'worker_inventory')
    check(old(*package)['result']['image'] == original, 'Wrong previous worker')
    sample = old('defense-run', 'inventory_scan', '--allow', 'inventory_scan', '--format', 'cyclone_dx',
                 '--input', EXAMPLE / 'fixtures/inventory.json')
    check(sample['result']['citation'] == reply['citation'], 'Independent measurement differs')
    history = old('defense-history')['attempts']
    check(len(history) == 2 and all(row['attempt']['request'] != step for row in history),
          'Expected two public receipts with managed evidence kept private')
    old('down')

    def service(command, action, **params):
        uid = created['project']
        data = subprocess.check_output(['docker', 'compose', '--env-file', '/dev/null', '-p', 'sk' + uid,
                                        'exec', '-T', 'engine', command, 'request'], cwd=folder,
                                       input=json.dumps(dict(action=action, **params)).encode(),
                                       env=dict(test.env, PROJECT_ID=uid), timeout=20)
        return json.loads(data)

    def upgrade(pending=None):
        current('upgrade')
        check(current('up')['project'] == created['project'], 'Project changed')
        records = current('defense-history')['attempts']
        if pending:
            end = service('scorchkit-runtime', 'worker', operation=dict(
                kind='finish', **pending, result=dict(kind='failed', reason='check_unavailable')))
            check(end['receipt']['outcome']['reason'] in ('context_changed', 'interrupted'),
                  'Old work still eligible for completion')
            check(records[0]['attempt']['request'] == pending['request'], 'Wrong pending request')
            records = records[1:]
        check(records == history, 'Changed historical receipts')
        check(current('managed', 'brief', *auth)['brief']['observed'] == observed, 'Changed producer')

    upgrade()
    current('down')
    old('rollback')
    old('up')
    check(old('defense-history')['attempts'] == history, 'Rollback lost evidence')
    context = dict(session=secrets.token_hex(16), image=original, present=True, grants=['worker_inventory'])
    binding = service('scorchkit', 'capabilities', context=context)['binding']
    pending = dict(request=secrets.token_hex(16), binding=binding)
    begin = service('scorchkit', 'worker', operation=dict(
        kind='begin', name='worker_inventory', context=context, **pending))
    check(begin['receipt']['outcome'] is None, 'No attempt in progress')
    old('down')
    upgrade(pending)
    previous_state = service('scorchkit-runtime', 'capabilities', context=context)
    check(not previous_state['worker_available'] and not previous_state['callable']
          and all('unqualified_worker' in op['gaps'] for op in previous_state['operations']),
          'Previous pin accepted for new work')
    image = release()['worker']
    check(image != original and current(*package)['result']['image'] == image, 'Old image used for new work')
    current('down')
    current('up')
    attempts = current('defense-history')['attempts']
    check(len(attempts) == 4 and all(item in attempts for item in history), 'Lost mixed history')
    check(current('managed', 'brief', *auth)['brief']['observed'] == observed, 'Relabeled evidence')
    print('PASS original inventory and package receipts, rollback before new work, mixed history after restart')


if __name__ == '__main__':
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        installation = Installation(Path(tmp).resolve(), Path(sys.argv[1]).resolve(strict=True))
        try:
            exercise(installation, (Path(sys.argv[2]) / CLI).resolve(strict=True))
        finally:
            installation.cleanup()
