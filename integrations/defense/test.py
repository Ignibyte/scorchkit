"""Public CLI and MCP acceptance against an immutable local image and disposable files."""
import hashlib
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
SAMPLE = ROOT.parent / 'project/template/modules/custom/example-report/fixtures/inventory.json'


def run(argv, env, expected=True, data=b''):
    p = subprocess.run(argv, input=data, capture_output=True, timeout=70, env=env)
    assert (p.returncode == 0) == expected, (argv[0], p.returncode, p.stderr[:500])
    assert b'fictional-private-string' not in p.stdout + p.stderr
    return p.stdout


def mcp(client, home, env):
    def request(method, params=None, i=None):
        body = dict(jsonrpc='2.0', method=method, params=params or {})
        if i is not None:
            body['id'] = i
        return json.dumps(body).encode() + b'\n'

    def call(name, i, **kw):
        return request('tools/call', dict(name=name, arguments=kw), i)

    source = home / 'sample'
    cmd = [client, 'mcp', source, '--format', 'cyclone_dx']
    opening = (request('initialize', {'protocolVersion': '2025-06-18', 'capabilities': {},
                                     'clientInfo': {'name': 'fixture', 'version': '1'}}, 1)
               + request('notifications/initialized') + request('tools/list', i=2))
    output = run(cmd, env, data=request('tools/list', i=0) + opening)
    first, init, listed = map(json.loads, output.splitlines())
    assert 'error' in first and init['result']['protocolVersion'] == '2025-06-18'
    assert [row['name'] for row in listed['result']['tools']] == ['inventory_scan', 'inventory_review']

    def error_message(data):
        return json.loads(data.splitlines()[-1])['result']['content'][0]['text']

    changed = home / 'changed'
    changed.write_bytes(b'edited')
    mismatch = run([*cmd, '--report', changed], env, data=opening + call('report_verify', 3))
    assert error_message(mismatch) == 'report_mismatch'
    source.write_bytes(b'invalid')
    assert error_message(run(cmd, env, data=opening + call('inventory_review', 3))) == 'invalid_inventory'
    source.write_bytes(SAMPLE.read_bytes())
    with subprocess.Popen([*cmd, '--report', home / 'saved'], env=env, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0) as server:
        server.stdin.write(opening)
        server.stdin.flush()
        def receive():
            if not select.select([server.stdout], [], [], 30)[0]:
                server.terminate()
                raise TimeoutError('MCP startup did not complete')
            return json.loads(server.stdout.readline(16384))
        assert receive()['id'] == 1
        tools = receive()['result']['tools']
        assert len(tools) == 3 and all(not row['inputSchema']['additionalProperties'] for row in tools)
        source.write_bytes(b'fictional-private-string')
        messages = (call('inventory_scan', 3) + call('inventory_review', 4) + call('report_verify', 5)
                    + call('inventory_scan', 6, path='fictional-private-string')
                    + call('unknown', 7) + request('other', i=8)
                    + b'{"jsonrpc":"2.0","id":9,"id":10,"method":"ping"}\n')
        try:
            out, err = server.communicate(messages, timeout=70)
        except subprocess.TimeoutExpired:
            server.terminate()
            raise
        assert server.returncode == 0 and b'fictional-private-string' not in out + err
        scan, review, verify, args, other, unknown, duplicate = map(json.loads, out.splitlines())
        assert scan['result']['structuredContent']['packages'] == 2
        assert review['result']['structuredContent']['review']['status'] == 'incomplete'
        assert verify['result']['structuredContent']['matches'] is True
        assert all('error' in item for item in [args, other, unknown, duplicate])
    source.write_bytes(SAMPLE.read_bytes())
    run(cmd, env, False, opening + b'a' * 32769)


def exercise(home, image):
    endpoint = os.environ.get('DOCKER_HOST') or subprocess.check_output(
        ['docker', 'context', 'inspect', '--format', '{{.Endpoints.docker.Host}}'], text=True).strip()
    assert endpoint.startswith('unix:///')
    env = dict(HOME=str(home), PATH=os.environ['PATH'], DOCKER_HOST=endpoint)
    install = [sys.executable, '-I', ROOT / 'install.py', image]
    client = home / '.local/bin/scorchkit-defense'
    redirect = home / 'other'
    redirect.mkdir()
    (home / '.local').symlink_to(redirect)
    run(install, env, False)
    assert not (redirect / 'bin').exists()
    (home / '.local').unlink()
    client.parent.mkdir(parents=True)
    client.write_bytes(b'keep')
    run(install, env, False)
    assert client.read_bytes() == b'keep'
    client.unlink()
    run(install, env)
    run(install, env)
    env['PATH'] = '/usr/bin:/bin'
    src = home / 'sample'
    saved = home / 'saved'
    src.write_bytes(SAMPLE.read_bytes())
    base = [src, '--format', 'cyclone_dx']
    body = run([client, 'scan', *base, '--save', saved], env)
    assert saved.read_bytes() == body and (saved.stat().st_mode & 0o777) == 0o600
    parsed = json.loads(body)
    assert parsed['evidence']['packages'] == 2
    assert parsed['evidence']['citation'] == 'e762b537b7eb48b28fda30b8982f9de09a75238580b16097714d18575de81230'
    assert parsed['review']['status'] == 'incomplete'
    assert b'2 without a declared version' in run([client, 'review', *base], env)
    run([client, 'scan', *base, '--save', saved], env, False)
    assert saved.read_bytes() == body
    verify = [client, 'verify', *base, '--report', saved]
    assert json.loads(run(verify, env))['matches']
    saved.write_bytes(body.replace(b'incomplete', b'fields_present'))
    run(verify, env, False)
    saved.write_bytes(body)
    src.write_bytes(src.read_bytes() + b' ')
    run(verify, env, False)
    src.write_bytes(SAMPLE.read_bytes())
    bad = dict(env, DOCKER_HOST='tcp://localhost:1')
    run([client, 'scan', *base], bad, False)
    link = home / 'link'
    link.symlink_to(src)
    run([client, 'scan', link, '--format', 'cyclone_dx'], env, False)
    run([client, 'scan', *base, '--save', link], env, False)
    assert src.read_bytes() == SAMPLE.read_bytes()
    mcp(client, home, env)
    fixtures = [
        ('cargo_lock', b'version = 4\n[[package]]\nname = "fictional-private-string"\nversion = "1"\n', 1, 0),
        ('npm_lock', b'{"lockfileVersion":3,"packages":{"":{},"node_modules/a":{"version":"1","integrity":"sample"}}}', 1, 1),
        ('spdx', b'{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[{"name":"a","SPDXID":"SPDXRef-a","versionInfo":"NOASSERTION"}]}', 0, 0),
        ('cyclone_dx', b'{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"name":"b","type":"library","version":"2","hashes":[{"alg":"example","content":"test"}]}]}', 1, 1)
    ]
    for fmt, data, versions, checksums in fixtures:
        src.write_bytes(data)
        answer = json.loads(run([client, 'scan', src, '--format', fmt], env))
        proof = answer['evidence']
        assert proof['sha256'] == hashlib.sha256(data).hexdigest()
        assert (proof['packages'], proof['declared_versions'], proof['declared_fingerprints']) == (1, versions, checksums)
        assert answer['review']['status'] == ('fields_present' if versions and checksums else 'incomplete')
    src.write_bytes(b'{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}')
    assert json.loads(run([client, 'scan', *base], env))['review']['status'] == 'empty'
    assert b'Metadata status empty' in run([client, 'review', *base], env)
    for raw in (b'', b'broken', b'x' * 1048577,
                b'{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"name":"b","type":"library","version":"1","version":"2"}]}'):
        src.write_bytes(raw)
        run([client, 'scan', *base], env, False)
    sample = [sys.executable, '-I', ROOT / 'example.py', home / 'project space']
    run(sample, env)
    run(sample, env, False)
    assert (home / 'project space/report.json').read_bytes() == body
    print('Passed CLI, 4 formats, replay, preservation, isolated install, example and bound MCP.')


if __name__ == '__main__':
    if not __debug__:
        sys.exit('Run acceptance with assertions enabled.')
    with tempfile.TemporaryDirectory() as scratch:
        exercise(Path(scratch).resolve(), sys.argv[1])
