#!/usr/bin/python3 -I
"""TICKET-125 - offline test for the acceptance harness plan.

Runs `acceptance.sh --dry-run` (no docker, no live run) and checks the per-rung plan matches the
ladder: each runnable rung is climbed with its own objective/regex and valid-policy engagement, and
gated rungs are skipped. Run from the repo root:
  python3 -I integrations/omp/acceptance_harness.py
"""
import json
import os
import subprocess

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
HARNESS = os.path.join(ROOT, 'integrations', 'project', 'ladder', 'acceptance.sh')
LADDER = os.path.join(ROOT, 'integrations', 'project', 'ladder', 'ladder.json')

CAPABILITIES = {'dast-scan', 'code-scan', 'infra-scan', 'cloud-scan', 'external-tool',
                'extension-execute', 'credential-use', 'exploit', 'local-state',
                'provider-refresh', 'webhook-delivery'}
EFFECTS = {'passive', 'active-safe', 'intrusive', 'credential-test', 'exploit'}


def check(cond, msg):
    if not cond:
        raise SystemExit('FAIL: ' + msg)


ladder = json.load(open(LADDER, encoding='utf-8'))
by_id = {r['id']: r for r in ladder['rungs']}

out = subprocess.run(['bash', HARNESS, '--dry-run'], capture_output=True, text=True, cwd=ROOT)
check(out.returncode == 0, 'acceptance.sh --dry-run exited %d: %s' % (out.returncode, out.stderr))
plans = [json.loads(line) for line in out.stdout.splitlines() if line.strip()]
check(len(plans) == len(by_id), 'expected one plan line per rung, got %d of %d' % (len(plans), len(by_id)))

climbed = 0
for plan in plans:
    rung = by_id[plan['rung']]
    if rung.get('requires_ticket') is not None:
        check(plan['action'] == 'skip', 'rung %d is gated and must be skipped' % plan['rung'])
        continue
    check(plan['action'] == 'climb', 'rung %d should be climbed' % plan['rung'])
    # REQ-001: plan carries the rung's own objective, regex, and a valid-policy engagement.
    check(plan['goal'] == rung['objective'], 'rung %d goal must be the rung objective' % plan['rung'])
    check(plan['objective_regex'] == rung['objective_regex'], 'rung %d regex mismatch' % plan['rung'])
    check(rung['objective_regex'] in plan['score_cmd'], 'rung %d score_cmd must carry its regex' % plan['rung'])
    eng = plan['engagement']
    check(eng['name'] == 'eng-rung%d' % plan['rung'], 'rung %d engagement name' % plan['rung'])
    check(rung['host'] in eng['allow'], 'rung %d engagement must allow its host' % plan['rung'])
    check(set(eng['capabilities']) <= CAPABILITIES, 'rung %d invalid capabilities' % plan['rung'])
    check(set(eng['effects']) <= EFFECTS, 'rung %d invalid effects' % plan['rung'])
    climbed += 1

check(climbed >= 1, 'at least one rung must be climbable in the plan')
print('OK REQ-001 dry-run plan: %d rungs climbed, %d gated skipped' % (climbed, len(by_id) - climbed))
print('PASS acceptance harness: per-rung plan matches the ladder, gated rungs skipped')
