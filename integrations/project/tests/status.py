"""Public private-report and approved excerpt flows. All services and records are disposable."""
import http.client
import json
import os
from pathlib import Path
import runpy
import socket
import subprocess
import sys
import tempfile
import time

from acceptance import CLI
from build import CANARY, check, digest, encode, grant
from configuration import DEPLOYMENT, RULE, metadata
from controls import Controls, ROOT, question
from ledger import inventory
from managed import authority
from reports import report


def browser(html, expected, folder):
    page = folder / 'private.html'
    page.write_text(html)
    with socket.socket() as reserve:
        reserve.bind(('127.0.0.1', 0))
        port = reserve.getsockname()[1]
    driver = subprocess.Popen([os.environ['SCORCHKIT_CHROMEDRIVER'], '--port=' + str(port),
                               '--allowed-ips=127.0.0.1'], stdout=subprocess.DEVNULL)

    def request(path, body=None, method='POST'):
        conn = http.client.HTTPConnection('127.0.0.1', port, timeout=18)
        try:
            conn.request(method, path, encode(body) if body is not None else None, {'Content-Type': 'application/json'})
            answer = conn.getresponse()
            value = json.loads(answer.read())['value']
            check(answer.status == 200, 'Browser check failed ' + path)
            return value
        finally:
            conn.close()

    session = ''
    try:
        for _ in range(100):
            try:
                if request('/status', method='GET')['ready']:
                    break
            except ConnectionRefusedError:
                time.sleep(.05)
        flags = ['--headless=new', '--no-first-run', '--disable-background-networking', '--disable-sync',
                 '--disable-component-update', '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1']
        options = {'goog:chromeOptions': dict(args=flags, binary=os.environ['SCORCHKIT_BROWSER']),
                   'goog:loggingPrefs': {'performance': 'ALL'}}
        session = '/session/' + request('/session', dict(capabilities=dict(alwaysMatch=options)))['sessionId']

        def cdp(name, **params):
            request(session + '/goog/cdp/execute', dict(cmd=name, params=params))

        cdp('Network.enable')
        cdp('Network.setBlockedURLs', urls=['http://*', 'https://*'])
        cdp('Emulation.setDeviceMetricsOverride', width=320, height=680, deviceScaleFactor=1, mobile=True)
        request(session + '/url', dict(url=page.as_uri()))
        for mode in ('none', 'active'):
            cdp('Emulation.setEmulatedMedia', features=[dict(name='forced-colors', value=mode)])
            state = request(session + '/execute/sync', dict(args=[], script="""
return [innerWidth, document.documentElement.scrollWidth, matchMedia('(forced-colors:active)').matches,
  document.querySelectorAll('script,img,link,iframe,object,audio,video,a,form').length,
  performance.getEntriesByType('resource').length,
  [...document.querySelectorAll('dd')].every(e=>e.offsetWidth>0 && e.offsetHeight>0 && e.scrollWidth<=e.clientWidth+1),
  document.body.innerText];"""))
            check(state[:6] == [320, 320, mode == 'active', 0, 0, True] and all(s in state[6] for s in expected),
                  'Constrained report mismatch ' + str(state[:6]))
        for event in request(session + '/log', dict(type='performance')):
            message = json.loads(event['message'])['message']
            if message['method'] == 'Network.requestWillBeSent':
                url = message['params']['request']['url']
                check(url == page.as_uri(), 'Unexpected report request')
    finally:
        try:
            if session:
                request(session, method='DELETE')
        finally:
            driver.terminate()
            driver.wait(timeout=10)


class Status(Controls):
    def display(self, owner, *options, fmt='json', denied=None):
        result = subprocess.run([CLI, 'managed', 'report', '--authority', authority(owner),
                                 '--format', fmt, *options], cwd=self.folder, env=self.env, capture_output=True,
                                timeout=40, text=True)
        check(CANARY not in result.stdout + result.stderr and 'example.invalid' not in result.stdout,
              'Private source disclosure')
        if denied:
            check(result.returncode == 1 and not result.stdout and denied in result.stderr,
                  'Wrong report denial ' + result.stderr[:180])
            return None
        check(result.returncode == 0 and result.stdout and not result.stderr, 'Report failed ' + result.stderr[:180])
        return result.stdout

    def receipt(self, owner, evidence, args):
        return self.examine(owner, evidence, args)['view']['questions'][0]['assessment']

    def change(self):
        self.begin(deployment=DEPLOYMENT)
        owner, view, args = self.prepare('configuration', encode(metadata(self)), **RULE)
        self.act(owner, grant('config', question='evidence'), 'agent')
        self.display('agent', denied='manager_required')
        old = self.receipt(owner, view, args)
        self.previous = owner
        self.advance(deployment=dict(DEPLOYMENT, id='deploy-2'))
        data = encode(metadata(self))
        bad = report()
        bad['runs'][0]['results'][0]['message']['text'] += '</dd><img src="https://example.invalid/"><script>bad()</script>'
        fixtures = [(data, dict(kind='configuration', **RULE)), (encode(bad), dict(kind='reports', format='sarif', origin='static')),
                    (encode(report(copies=0)), dict(kind='reports', format='sarif', origin='static'))]
        questions = [dict(id=name, criterion=dict(fields, sha256=digest(raw)))
                     for name, (raw, fields) in zip(['evidence', 'saved', 'empty'], fixtures)]
        questions.append(inventory('missing', None))
        self.owner = 'review-private'
        view = self.protected(self.owner, questions, limit=3)
        self.act(self.owner, dict(kind='reviewer_status', entry=dict(state='declined', model='f'*64, session='e'*64)))
        for q, (raw, fields) in zip(questions, fixtures):
            path = self.folder / '.local/record'
            path.write_bytes(raw)
            answer = self.examine(self.owner, view, ['--allow', fields['kind'], '--question', q['id'], '--input', path])
            view = dict(identity=answer['view']['head'])
        self.act(self.owner, dict(kind='end_with_gaps'))
        self.display(self.owner, '--since', authority('agent'), denied='manager_required')
        options = ['--since', authority(owner)]
        prior = json.loads(self.display(self.owner, *options))
        self.cli('down')
        self.cli('up')
        data = json.loads(self.display(self.owner, *options))
        check(data['summary'] == prior['summary'] and data['summary']['reviewer'] == 'declined'
              and data['summary']['remaining'] == 0 and data['summary']['stop'] == 'attempt_limit'
              and data['summary']['next_owner'] == 'operator' and data['summary']['status'] == 'ended_with_gaps',
              'Lost stop or ownership')
        impacted = data['comparison'][0]
        check(impacted['impact'] == 'stale' and impacted['dependency'] == 'deployment'
              and impacted['citation'] == old['citation'] and impacted['current_citation'] != old['citation'],
              'Lost prior evidence')
        rows = {q['question']: q for q in data['questions']}
        check(rows['missing']['state'] == 'unknown' and rows['missing']['citation'] is None
              and rows['empty']['state'] == 'empty' and rows['saved']['state'] == 'reported'
              and rows['evidence']['state'] == 'supplementary' and rows['evidence']['capture_age_seconds'] >= 0
              and rows['saved']['capture_age_seconds'] is None, 'Misleading evidence')
        must = [old['citation'], impacted['current_citation'], 'stale', 'unknown', 'empty', 'declined',
                'attempt_limit', 'review_gaps_before_new_plan', 'missing_inventory', 'deploy-2', 'proof_required']
        text = self.display(self.owner, *options, fmt='terminal')
        html = self.display(self.owner, *options, fmt='html')
        check(all(s in text and s in html for s in must), 'Private displays differ')
        browser(html, must, self.root)
        print('PASS changed release, private comparison, refusal and budget, restart, 320px and forced colors offline')

    def approval(self, scope):
        pin = json.loads(self.display(self.owner, *scope, '--preview'))
        self.display(self.owner, *scope, '--export', pin['approval'], denied='approval_required')
        check(json.loads(self.display(self.owner, *scope, '--approve', pin['approval']))['state'] == 'approved',
              'Approval missing')
        return pin

    def sharing(self):
        scope = ['--question', 'saved', '--audience', 'd'*64, '--until', str(int(time.time()) + 900)]
        pin = self.approval(scope)
        approval = pin['approval']
        self.direct(self.auth(self.owner), dict(kind='report', format='json',
                    share=dict(mode='withdraw', operator='a'*64, approval=approval)), reason='operator_required')
        self.cli('down')
        self.cli('up')
        exported = {}
        for fmt in ('json', 'terminal', 'html'):
            data = exported[fmt] = self.display(self.owner, *scope, '--export', approval, fmt=fmt)
            check(data == pin['displays'][fmt] and 'reported' in data
                  and all(k not in data for k in (approval, self.uid, self.rev, 'deploy-2', 'd'*64, 'declined',
                                                  'sample/checkout', 'script>', 'review-private')),
                  'Changed excerpt or disclosed private context')
        browser(exported['html'], ['reported', 'external_summary'], self.root)
        runpy.run_path(str(ROOT / 'integrations/status/test.py'))['reattach'](exported['terminal'].encode())
        for index, value in [(1, 'empty'), (3, 'f'*64), (5, str(int(scope[5])-1))]:
            altered = scope.copy()
            altered[index] = value
            self.display(self.owner, *altered, '--export', approval, denied='approval_mismatch')
        self.display(self.owner, *scope, '--export', 'c'*64, denied='approval_mismatch')
        self.display(self.owner, '--withdraw', approval)
        for fmt in ('json', 'terminal', 'html'):
            self.display(self.owner, *scope, '--export', approval, fmt=fmt, denied='withdrawn')
        self.display(self.owner, *scope, '--approve', approval, denied='withdrawn')
        short = [*scope[:-1], str(int(time.time())+6)]
        pending = self.approval(short)
        time.sleep(max(0, int(short[-1]) + 1 - time.time()))
        self.display(self.owner, *short, '--export', pending['approval'], denied='invalid_disclosure_scope')
        audit = self.bound(self.owner, 'audit')['events']
        check(any(e['operation'] == 'report' and (e.get('observation') or {}).get('action') == 'withdraw'
                  for e in audit), 'Missing withdrawal audit')
        self.advance(deployment=dict(DEPLOYMENT, id='deploy-3'))
        self.display(self.owner, *scope, '--export', approval, denied='plan_not_current')
        print('PASS consent, digest and audience, exact approved displays, tmux, expiry, withdrawal and supersession')

    def facts(self):
        self.launch_policy()
        self.owner = 'verified'
        self.protected(self.owner, [question('TENANT')], limit=1)
        scope = ['--question', 'tenant', '--audience', 'a'*64, '--until', str(int(time.time()) + 600)]
        pin = self.approval(scope)
        self.examine(self.owner, dict(identity=self.view(self.owner)['head']), self.selection('TENANT'))
        self.display(self.owner, *scope, '--export', pin['approval'], denied='approval_mismatch')
        doc = json.loads(self.display(self.owner))
        check(doc['questions'][0]['state'] == 'verified' and doc['requirements'], 'Formal proof lost or overclaim')
        print('PASS changed evidence invalidates approval and formal verification stays distinct from closure')

    def context(self):
        from certificates import FIRST, PEM, RULE as DATES, WARNING
        from managed import CHECK, INPUT, request
        from provenance import fixture, inventory as packages

        q = inventory('missing', None)
        second = [dict(id='tenant', criterion=dict(kind='tenant'))]
        self.protected('earlier', [q, *second])
        self.protected('later', [dict(q, depends_on=['tenant']), *second])
        doc = json.loads(self.display('later', '--since', authority('earlier')))
        check(doc['release']['since'] == self.rev and not doc['release']['changes']
              and [r['change'] for r in doc['comparison']] == ['prerequisites_changed', 'no_receipts'],
              'Wrong same-release baseline or inferred receipt')
        owner, view, args = self.prepare('certificates', PEM, **dict(DATES, deployment=self.deployment['id']))
        self.examine(owner, view, args)
        row, = json.loads(self.display(owner))['questions']
        excerpt = json.loads(self.display(owner, '--question', 'evidence', '--audience', 'd'*64, '--until',
                                          str(int(time.time()) + 90), '--preview'))
        check(row['reference_time'] == FIRST and row['next_transition'] == WARNING and
              'current_at_reference' in excerpt['displays']['terminal'], 'Certificate time omitted')
        sample = (self.folder / INPUT[1]).read_bytes()
        view = self.protected('worker', [inventory('inventory', sample)], limit=1)
        result = self.bound('worker', 'step', *CHECK, '--parent', view['identity'], '--request-id', request())
        doc = json.loads(self.display('worker'))
        check(doc['questions'][0]['receipt_at'] == result['receipt']['outcome']['finished']
              and doc['summary']['next_question'] == 'inventory', 'Missing receipt time or handoff')

        data = packages('MIT')
        record, trust = fixture(self, data)
        until = int(time.time()) + 16
        criterion = dict(kind='provenance', profile='release', sha256=digest(data), record=digest(record),
                         trust=dict(trust, valid_until=until))
        view = self.protected('trust', [dict(id='release', criterion=criterion)], seconds=11)
        source = self.folder / '.local/software.json'
        producer = self.folder / '.local/producer.json'
        source.write_bytes(data)
        producer.write_bytes(record)
        self.examine('trust', view, ['--question', 'release', '--allow', 'provenance', '--input', source, '--record', producer])
        before = json.loads(self.display('trust'))['questions'][0]
        time.sleep(max(0, until + 1 - time.time()))
        after = json.loads(self.display('trust'))
        check(before['state'] == 'verified' and after['questions'][0]['state'] == 'stale'
              and after['summary']['next_action'] == 'renew_expired_evidence'
              and after['questions'][0]['citation'] == before['citation'], 'Trust expiry lost')
        print('PASS chosen baseline, certificate reference, worker finish, handoff and elapsed producer trust')

    def launch_policy(self):
        from controls import TRUST, BUILD_ID
        self.advance(build=dict(id=BUILD_ID, components=['web']), deployment=dict(DEPLOYMENT, build=BUILD_ID),
                     control_policy=TRUST)


if __name__ == '__main__':
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        project = Status(Path(tmp).resolve(), Path(sys.argv[1]).resolve(strict=True))
        try:
            project.change()
            project.sharing()
            project.context()
            project.facts()
        finally:
            project.cleanup()
