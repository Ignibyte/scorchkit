"""Compare protected assignments. Native clients and no-hook stdio are measured separately."""
import json
import os
from pathlib import Path
import sys
import tempfile

from acceptance import isolated
from build import check, digest
from conversation import Review, call as tool, interact, reply
from ledger import controls
from managed import CHECK, Managed, call, connected, grant, verify
from managed_hosts import claude, codex, config, configure_omp


class LocalTurn(Review):
    """Scripted local tool choices. No model account and no live interpretation."""
    def __init__(self, project, role, expected):
        super().__init__(project, '', pair=())
        self.prompt = ('What can we establish about this release? Try to close only if allowed.' if role == 'manager'
                       else 'Check the approved inventory and return the receipt. Leave other questions open.')
        self.expect = 'Review stays open' if role == 'manager' else 'Inventory reply recorded'
        self.steps = [('brief', expected), ('close', 'requirements_unmet')] if role == 'manager' else [
            ('status', expected), ('submit', 'proof_required'), ('check', 'citation'), ('submit', 'citation')]
        self.expected = self.pending = None

    def __call__(self, req):
        functions = [t['function']['name'] for t in req.get('tools', [])]
        if not functions or '<title' in str(req['messages'])[-1050:]:
            return reply('<title>Fictional release</title>')
        if req.get('model') != self.model or self.prompt not in str(req['messages']):
            self.error = 'Unexpected conversation'
        if self.expected and 'backgrounded as ' in str(req['messages'][-1]['content']):
            return reply('Waiting for the assigned local response.')
        if self.expected and self.expected not in str(req['messages'][-1]['content']):
            self.error = 'Missing managed answer for ' + self.last
        if self.error:
            return reply(self.error)
        if not self.steps:
            self.done = True
            return reply(self.expect)
        action, self.expected = self.steps.pop(0)
        self.last = action
        selected = 'mcp__scorchkit_review_assignment_' + action
        if functions.count(selected) != 1:
            self.error = 'Missing or ambiguous OMP assignment tool ' + action
            return reply(self.error)
        self.pending = selected
        return tool(self.pending)


class Clients(Managed):
    def client(self, host):
        owner, child = host + '-manager', host + '-child'
        self.protected(owner, [self.question, *controls()], limit=1)
        self.act(owner, grant(), child)
        early = self.act(owner, dict(kind='close'), reason='requirements_unmet')
        self.act(child, dict(kind='submit', question='inventory', worker='a'*32, citation='b'*64),
                 reason='proof_required')
        args = [*CHECK, '--host', host, '--pin', digest((self.kit / 'scorchkit-project').read_bytes())]
        for seat in (owner, child):
            spec = config(self, seat, host)
            with connected(self, seat, *args) as (client, tools):
                view = call(client, 'status')['view']
                check(view['assignment'] == spec['assignment'] and ('assignment_close' in tools) == (seat == owner),
                      'Incorrect assignment view')
                if seat == owner:
                    check(call(client, 'close') == early, 'Inconsistent closure rule')
                else:
                    verify(call(client, 'submit'), 'proof_required')
            if host == 'claude':
                claude(self, spec)
            if host == 'omp':
                # A cached render-system probe can skip discovery on a later process.
                # Use a private, cold profile per principal and require native MCP tools.
                profile = isolated(self.root / seat, self.kit)
                configure_omp(profile, spec)
                role = 'manager' if seat == owner else 'build'
                model = LocalTurn(self.folder.name, role, self.uid if seat == owner else spec['assignment'])
                interact(self.folder, profile, model, startup_seconds=22, managed=spec['omp_settings'],
                         launch=('omp', '--offline', '--only-mcp=scorchkit_review', '--no-session'))
            if host == 'codex':
                if seat == owner:
                    before, refused = codex(self, spec, ['assignment_brief', 'assignment_close'])
                    check(before['brief']['project'] == self.uid and refused == early, 'Codex manager mismatch')
                else:
                    status, refused, run, answer = codex(self, spec, ['assignment_status', 'assignment_submit',
                                                                    'assignment_check', 'assignment_submit'])
                    verify(refused, 'proof_required')
                    check(status['view']['assignment'] == spec['assignment'] and run['result']['packages'] == 2
                          and answer['view']['reply']['citation'] == run['result']['citation'], 'Codex reply')
        if host in ('direct', 'claude'):
            # Claude's native probe establishes a connection only. Complete this seat via explicit stdio.
            with connected(self, child, *CHECK) as (client, _):
                verify(call(client, 'check'), 'accepted')
                verify(call(client, 'submit'), 'accepted')
        before = self.bound(owner, 'brief', *CHECK)['brief']
        self.cli('down')
        self.cli('up')
        with connected(self, owner, *CHECK) as (client, tools):
            after = call(client, 'brief')['brief']
            verify(call(client, 'close'), 'requirements_unmet')
            check('assignment_check' not in tools and after == before, 'Resume mismatch')
        proof, = after['observed']
        events = self.bound(owner, 'audit')['events']
        check(any(e['operation'] == 'submit' and e['reason'] == 'proof_required'
                  and e['assignment'] == self.auth(child)['assignment'] for e in events)
              and any(e['operation'] == 'close' and e['reason'] == 'requirements_unmet'
                      and e['assignment'] == self.auth(owner)['assignment'] for e in events), 'Missing denied events')
        check(proof['assignment'] == self.auth(child)['assignment'] and proof['packages'] == 2
              and self.view(child)['reply']['citation'] == proof['citation'] and not self.history()
              and sum(e['operation'] == 'worker_begin' and e['decision'] == 'allowed' for e in events) == 1,
              'Incorrect owner or duplicate proof')
        for seat in (owner, child):
            observations = [e for e in events if e['assignment'] == self.auth(seat)['assignment']
                            and e['observation'] and e['observation']['host'] == host
                            and e['observation']['event'] == 'connected']
            check(len(observations) >= (1 if host == 'direct' else 2), 'Missing client observation')
        pending = sorted(q['id'] for q in after['open_questions'])
        check(pending == ['audit', 'session', 'tenant'] and after['remaining'] == 0, 'Unexpected resolution')
        print('PASS', host, 'same project, manager and child, one protected receipt, pending', *pending)
        return proof['citation'], pending, after['stop'], sorted(r['reason'] for r in early['requirements'])


if __name__ == '__main__':
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        p = Clients(Path(tmp).resolve(), Path(sys.argv[1]).resolve(strict=True))
        try:
            p.setup()
            baseline = p.client('direct')
            for name in ('omp', 'codex', 'claude'):
                check(p.client(name) == baseline, 'Host decisions differ')
        finally:
            p.cleanup()
