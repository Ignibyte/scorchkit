"""Probe real native clients with private configuration. No prompt, account or model turn."""
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile

from capabilities import check, test_codex
from managed import Managed, CHECK, authority, grant

SERVER = 'scorchkit_review'


def config(p, name, host):
    spec = p.cli('managed', 'config', '--host', host, '--authority', authority(name), *CHECK)
    check(not spec['trusted_hook'] and p.auth(name)['key'] not in json.dumps(spec), 'Unsafe launcher')
    return spec


def codex(p, spec, tools):
    home = Path(tempfile.mkdtemp(dir=p.root, prefix='codex-'))
    (home / 'config.toml').write_text('[projects.' + json.dumps(str(p.folder)) +
        ']\ntrust_level = "trusted"\n[analytics]\nenabled = false\n')
    if spec.get('registration') != 'project_file_only':
        (p.folder / '.codex').mkdir(exist_ok=True)
        (p.folder / '.codex/config.toml').write_text('[mcp_servers.' + SERVER + ']\n' +
            ''.join(k + ' = ' + json.dumps(spec[k]) + '\n' for k in ('command', 'args', 'cwd')) +
            'env_vars = ["DOCKER_HOST", "TMPDIR"]\n')
    env = dict(p.env, CODEX_HOME=str(home))
    client = subprocess.Popen([shutil.which('codex'), 'app-server'], env=env, cwd=p.folder,
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    rpc = test_codex.request
    try:
        signal.alarm(100)
        rpc(client, 1, 'initialize', clientInfo=dict(name='review_fixture', version='1.0.0'),
            capabilities=dict(experimentalApi=True))
        rpc(client, None, 'initialized')
        thread = rpc(client, 2, 'thread/start', cwd=str(p.folder), ephemeral=True,
                     sandbox='read-only')['thread']['id']
        status = rpc(client, 3, 'mcpServerStatus/list', threadId=thread, detail='full')
        active = [s['tools'] for s in status['data'] if s['name'] == SERVER]
        check(len(active) == 1 and set(tools) <= set(active[0]), 'Codex missing assignment tools')
        answers = []
        for i, name in enumerate(tools, 4):
            reply = rpc(client, i, 'mcpServer/tool/call', threadId=thread, server=SERVER, tool=name, arguments={})
            answers.append(reply['structuredContent'])
        return answers
    finally:
        signal.alarm(0)
        client.stdin.close()
        try:
            client.wait(timeout=6)
        except subprocess.TimeoutExpired:
            client.terminate()
            client.wait(timeout=6)


def claude(p, spec):
    env = dict(p.env, CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC='1', DISABLE_AUTOUPDATER='1',
               DISABLE_TELEMETRY='1', CLAUDE_CONFIG_DIR=tempfile.mkdtemp(dir=p.root, prefix='claude-'))
    def command(*args):
        return subprocess.run([shutil.which('claude'), 'mcp', *args], env=env, cwd=p.folder,
                              text=True, capture_output=True, timeout=55, check=True).stdout
    command('add', '--scope', 'local', SERVER, '-e', 'DOCKER_HOST=' + env['DOCKER_HOST'],
            '--', spec['command'], *spec['args'])
    status = command('list')
    check(SERVER in status and 'Connected' in status, 'Claude Code missing connection')


def configure_omp(env, spec):
    home = Path(env['HOME']) / '.omp/agent'
    home.mkdir(parents=True, exist_ok=True)
    # Keep an assignment's server lifetime local to this one native client.
    settings = dict(spec['omp_settings'], models={'offline': True}, startup={'checkUpdate': False})
    (home / 'config.yml').write_text(json.dumps(settings))
    config = dict(command=spec['command'], args=spec['args'], cwd=spec['cwd'],
                  env={'DOCKER_HOST': env['DOCKER_HOST']})
    (home / 'mcp.json').write_text(json.dumps(dict(mcpServers={SERVER: config})))


def omp(p, spec):
    configure_omp(p.env, spec)
    proc = subprocess.run(['omp', 'render-system', '--tool-prompts'], env=dict(p.env, OMP_OFFLINE='1'),
                          cwd=p.folder, text=True, capture_output=True, timeout=55)
    check(proc.returncode == 0 and 'assignment_status' in proc.stdout, 'OMP missing active tool')


def exercise(p):
    p.setup()
    p.protected(limit=1)
    for seat in ('claude', 'omp', 'codex'):
        p.act('manager', grant(), seat)
    original = p.view('manager')
    seats = set()
    for host, probe in [('claude', claude), ('omp', omp), ('codex', codex)]:
        spec = config(p, host, host)
        check(spec['assignment'] not in seats and p.auth(host)['project'] == p.uid
              and p.auth(host)['review'] == p.auth('manager')['review'], 'Incorrect seat')
        seats.add(spec['assignment'])
        p.bound(host, 'audit', reason='manager_required')
        if host == 'codex':
            status, run, reply = probe(p, spec, ['assignment_status', 'assignment_check', 'assignment_submit'])
            check(status['view']['assignment'] == spec['assignment'] and run['result']['packages'] == 2
                  and reply['view']['reply']['citation'] == run['result']['citation'], 'Codex evidence mismatch')
        else:
            probe(p, spec)
            check(p.view('manager')['head'] == original['head'] and not p.history(), 'Discovery changed history')
        events = p.bound('manager', 'audit')['events']
        check(any(e['decision'] == 'allowed' and e['assignment'] == spec['assignment']
                  and e['observation'] and e['observation']['host'] == host
                  and e['observation']['event'] == 'connected' for e in events), 'Missing ' + host + ' observation')
        print('PASS', host, 'observed initialized connection',
              'and status, check, reply' if host == 'codex' else 'without model turn')
    manager = p.view('manager')
    proof, = p.bound('manager', 'brief')['brief']['observed']
    check(manager['status'] == 'active' and manager['shared_remaining'] == 0 and not p.history()
          and proof['assignment'] == p.auth('codex')['assignment'] and proof['citation'] == run['result']['citation'],
          'Unexpected closure, exposure or duplicate work')


if __name__ == '__main__':
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as directory:
        fixture = Managed(Path(directory).resolve(), Path(sys.argv[1]).resolve(strict=True))
        try:
            exercise(fixture)
        finally:
            fixture.cleanup()
