"""Exercise the Linux guest's stdin contract with a disposable local review service."""
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
MARKER = 'synthetic-guest-private'


def service():
    name, target = sys.argv[3], sys.argv[5]
    citation = hashlib.sha256(f'inventory/v1:cargo_lock:{target}:1'.encode()).hexdigest()
    revision = 0
    for line in sys.stdin:
        request = json.loads(line)
        if 'id' not in request:
            continue
        result = {}
        if request['method'] == 'tools/list':
            result = {'tools': [dict(name=n) for n in ('review_catalog', 'review_step')]}
        if request['method'] == 'tools/call':
            params = request['params']
            if params['name'] == 'review_catalog':
                data = dict(available=['cargo_lock'], artifact=target, pinned_module='cargo_lock',
                            modules={'tools': []})
            else:
                action = json.loads(params['arguments']['request_json'])['action']['kind']
                if action != 'show':
                    revision += 1
                task = dict(target_id=target, run_id='c' * 64)
                observed = dict(packages=1, origin='observed_lockfile', citation=citation)
                data = dict(name=name, revision=revision, events=[dict(observed=observed)],
                            review=dict(run=dict(task=task), citation=citation, outcome='achieved'))
            result = dict(structuredContent=data, content=[dict(text='guest result', password=MARKER)])
        print(json.dumps(dict(id=request['id'], result=result)), flush=True)


def guest():
    # Simulate the two Linux-only provisioning boundaries. Keep the actual RPC client,
    # command, assignment checks, private files and record writer in the exercised path.
    if sys.version_info < (3, 11):
        from pip._vendor import tomli
        sys.modules['tomllib'] = tomli
    main = runpy.run_path(str(HERE / 'guest.py'))['main']
    command = [sys.executable, '-I', str(Path(__file__).resolve()), 'service']
    main.__globals__.update(ROOT=Path.cwd(), profile=lambda: (command, {}, 0), retain=lambda *_: None)
    main()


def exercise(replay):
    data = b'version = 3\n[[package]]\nname = "sample"\nversion = "1"\n'
    with tempfile.TemporaryDirectory(dir='/private/tmp') as tmp:
        proc = subprocess.run([sys.executable, '-I', Path(__file__).resolve(), 'guest'], cwd=tmp,
                              input=data, capture_output=True, env={'PATH': '/usr/bin:/bin'}, timeout=20)
        assert proc.returncode == 0, proc.stderr
        receipt = json.loads(proc.stdout)['record']
        path = Path(tmp) / 'observability' / receipt['run']
        output = replay('report', path, '--pin', receipt['sha256'])
        assert output.count(' tool review_step ') == 6 and output.count(' tool review_catalog ') == 1
        assert MARKER not in output and 'guest result' in output
        assert all(MARKER.encode() not in f.read_bytes() for f in path.rglob('*') if f.is_file())
        assert len(list((path / 'blobs').iterdir())) < len((path / 'events.jsonl').read_text().splitlines())
        card = json.loads(replay('score', path))
        assert card['calls']['tools'] == 7 and card['provenance']['observed'] == ['citation', 'packages']
        print('Guest catalog, six review steps, nested redaction and deduplicated content verified.')


if __name__ == '__main__':
    {'guest': guest, 'service': service}[sys.argv[1]]()
