"""Public reader scenarios against copies of complete, disposable inventory runs."""
import hashlib
import json
from pathlib import Path
import shutil
import tempfile


def encode(row):
    return json.dumps(row, sort_keys=True, separators=(',', ':')).encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def rewrite(path, rows):
    """Give a changed fixture a coherent local chain to exercise semantic checks and pinning."""
    raw, previous = [], '0' * 64
    for ordinal, row in enumerate(rows, 1):
        row.pop('checksum')
        row.update(ordinal=ordinal, previous=previous)
        previous = row['checksum'] = sha(encode(row))
        raw.append(encode(row))
    (path / 'events.jsonl').write_bytes(b'\n'.join(raw) + b'\n')
    manifest = json.loads((path / 'manifest.json').read_bytes())
    manifest.update(head=previous, count=len(rows))
    (path / 'manifest.json').write_bytes(encode(manifest))
    (path / 'seal').write_text(sha(encode(manifest)))


def replace_payload(path, rows, row, value):
    old = path / 'blobs' / row['blob']
    data = encode(value)
    row['blob'] = sha(data)
    (path / 'blobs' / row['blob']).write_bytes(data)
    if all(r['blob'] != old.name for r in rows):
        old.unlink()
    rewrite(path, rows)


def exercise(direct, fresh, replay):
    with tempfile.TemporaryDirectory(dir=direct.parent.parent) as scratch:
        base = Path(scratch)
        original = (direct / 'seal').read_text()
        assert not replay('report', direct, '--pin', '0' * 64, ok=False)

        def copy(source=direct):
            path = base / str(len(list(base.iterdir())))
            return shutil.copytree(source, path)

        for kind in ('missing', 'changed', 'extra', 'linked', 'tail', 'order', 'open', 'duplicate', 'mode',
                     'wrong-call', 'missing-agent', 'wrong-run', 'wrong-parent'):
            path = copy(fresh)
            events = path / 'events.jsonl'
            lines = events.read_bytes().splitlines(keepends=True)
            rows = [json.loads(line) for line in lines]
            blob = path / 'blobs' / rows[1]['blob']
            if kind == 'missing':
                blob.unlink()
            elif kind == 'changed':
                blob.write_bytes(blob.read_bytes() + b' ')
            elif kind == 'extra':
                (path / 'blobs' / ('f' * 64)).write_bytes(b'{}')
            elif kind == 'linked':
                blob.unlink()
                blob.symlink_to(fresh / 'blobs' / blob.name)
            elif kind == 'mode':
                blob.chmod(0o644)
            elif kind == 'tail':
                events.write_bytes(b''.join(lines[:-1]))
            elif kind == 'open':
                (path / 'seal').unlink()
            elif kind == 'order':
                lines[1], lines[2] = lines[2], lines[1]
                events.write_bytes(b''.join(lines))
            elif kind == 'duplicate':
                events.write_bytes(lines[0] + events.read_bytes())
            elif kind in ('wrong-call', 'wrong-run'):
                rows[2].update({'call': 99} if kind == 'wrong-call' else {'run': '1' * 32})
                rewrite(path, rows)
            else:
                manifest = json.loads((path / 'manifest.json').read_bytes())
                if kind == 'missing-agent':
                    manifest['agents'].pop()
                else:
                    manifest['agents'][-1]['parent'] = None
                (path / 'manifest.json').write_bytes(encode(manifest))
                (path / 'seal').write_text(sha(encode(manifest)))
            for command in ('verify', 'report', 'score'):
                assert not replay(command, path, ok=False), kind

        for decision in ('escape', 'unknown'):
            path = copy()
            rows = list(map(json.loads, (path / 'events.jsonl').read_bytes().splitlines()))
            rows[1]['status'] = decision
            rewrite(path, rows)
            assert json.loads(replay('verify', path))['integrity'] == 'consistent'
            assert not replay('verify', path, '--pin', original, ok=False)
            card = json.loads(replay('score', path, ok=False))
            assert card['objective_met'] and not card['confinement']['pass'] and card['verdict'] == 'FAIL'

        # A coherent local checksum cannot turn missing or mismatched evidence into coverage.
        for defect in ('unmatched', 'false-cache', 'guest-gap', 'count'):
            path = copy(direct if defect == 'count' else fresh)
            rows = list(map(json.loads, (path / 'events.jsonl').read_bytes().splitlines()))
            if defect == 'unmatched':
                target = next(row for row in rows if row['kind'] == 'close' and row['agent'] == 1)
            elif defect == 'count':
                target = rows[-1]
            else:
                target = rows[0]
            body = json.loads((path / 'blobs' / target['blob']).read_bytes())
            if defect == 'unmatched':
                body['assignment'] = 'other'
            elif defect == 'false-cache':
                body['context']['prior'] = {}
            elif defect == 'guest-gap':
                body['context']['guests'] = [None, None]
            else:
                body['criterion'] = 'count'
            replace_payload(path, rows, target, body)
            assert json.loads(replay('score', path, ok=False))['verdict'] == 'FAIL'
        legacy = base / 'legacy'
        legacy.mkdir(mode=0o700)
        file = legacy / 'manifest.json'
        data = encode(dict(schema='scorchkit.observability/v1'))
        file.write_bytes(data)
        assert 'legacy-unverified' in replay('report', legacy, ok=False)
        assert file.read_bytes() == data
