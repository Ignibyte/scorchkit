"""Exercise a real local Codex MCP client on the fictional example, with no model turn."""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile

BASE = Path(__file__).resolve().parent
SAMPLE = BASE.parent / 'project/template/modules/custom/example-report/fixtures/inventory.json'


def request(client, seq, method, **params):
    message = dict(jsonrpc='2.0', method=method, params=params)
    if seq is not None:
        message['id'] = seq
    client.stdin.write(json.dumps(message) + '\n')
    client.stdin.flush()
    if seq is None:
        return
    for _ in range(256):
        response = json.loads(client.stdout.readline(1 << 20))
        if response.get('id') == seq:
            if 'error' in response:
                raise RuntimeError('Local Codex request failed for ' + method)
            return response['result']
    raise RuntimeError('Missing Codex response')


def verify(client, root):
    request(client, 1, 'initialize', clientInfo=dict(name='defense_fixture', version='0.1.0'),
            capabilities=dict(experimentalApi=True))
    request(client, None, 'initialized')
    thread = request(client, 2, 'thread/start', cwd=str(root), ephemeral=True,
                     approvalPolicy='never', sandbox='read-only')['thread']['id']
    status = request(client, 3, 'mcpServerStatus/list', threadId=thread, detail='full')
    server = 'scorchkit_defense'
    bound = [s for s in status['data'] if s['name'] == server]
    names = ['inventory_scan', 'inventory_review', 'report_verify']
    assert len(bound) == 1 and sorted(bound[0]['tools']) == sorted(names)
    answers = {}
    for i, tool in enumerate(names, 4):
        result = request(client, i, 'mcpServer/tool/call', threadId=thread,
                         server=server, tool=tool, arguments={})
        assert not result.get('isError')
        answers[tool] = result['structuredContent']
    scan = answers['inventory_scan']
    assert scan['packages'] == 2 and scan['citation'] == 'e762b537b7eb48b28fda30b8982f9de09a75238580b16097714d18575de81230'
    assert answers['inventory_review']['evidence'] == scan
    assert answers['inventory_review']['review']['status'] == 'incomplete'
    assert answers['report_verify'] == dict(matches=True, citation=scan['citation'])
    print('Codex discovered and called all three bound tools. Review incomplete. Replay matched.')


def exercise(home, image):
    root = home / 'Local defense sample'
    config = home / 'codex'
    config.mkdir()
    env = dict(CODEX_HOME=str(config), PATH=os.environ['PATH'], HOME=str(home), LANG='en_US.UTF-8')
    endpoint = os.environ.get('DOCKER_HOST') or subprocess.check_output(
        ['docker', 'context', 'inspect', '--format', '{{.Endpoints.docker.Host}}'], text=True).strip()
    assert endpoint.startswith('unix:///')
    for args in (['docker', 'context', 'create', 'fixture', '--docker', 'host=' + endpoint],
                 ['docker', 'context', 'use', 'fixture'],
                 [sys.executable, '-I', BASE / 'install.py', image],
                 [sys.executable, '-I', BASE / 'example.py', root]):
        subprocess.run(args, env=env, check=True, capture_output=True, timeout=100)
    assert (root / 'inventory.json').read_bytes() == SAMPLE.read_bytes()
    settings = '[projects.' + json.dumps(str(root)) + ']\ntrust_level = "trusted"\n[analytics]\nenabled = false\n'
    (config / 'config.toml').write_text(settings)
    client = subprocess.Popen(['codex', 'app-server'], cwd=root, env=env, stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    try:
        signal.alarm(90)
        verify(client, root)
    finally:
        signal.alarm(0)
        client.stdin.close()
        try:
            client.wait(timeout=5)
        except subprocess.TimeoutExpired:
            client.terminate()
            client.wait(timeout=5)


def expired(*_):
    raise TimeoutError('Codex did not return the local fixture result')


if __name__ == '__main__':
    if not __debug__:
        sys.exit('Run acceptance with assertions enabled.')
    signal.signal(signal.SIGALRM, expired)
    with tempfile.TemporaryDirectory() as private:
        exercise(Path(private).resolve(), sys.argv[1])
