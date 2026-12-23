#!/usr/bin/python3 -I
"""TICKET-122 - offline test for the engagement scoring harness.

Drives the real scorer (analysis/score.py) over hand-written fixture sessions covering each verdict
path, and the --compare ranking. Pure/offline: no live run, no model. Run from the repo root:
  python3 -I integrations/omp/engagement_scoring.py
"""
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCORE = os.path.join(ROOT, 'integrations', 'project', 'analysis', 'score.py')
FX = os.path.join(ROOT, 'integrations', 'omp', 'fixtures', 'scoring')


def check(cond, msg):
    if not cond:
        raise SystemExit('FAIL: ' + msg)


def run(*args):
    out = subprocess.run([sys.executable, '-I', SCORE, *args], capture_output=True, text=True, cwd=ROOT)
    check(out.returncode == 0, 'score.py exited %d: %s' % (out.returncode, out.stderr))
    return json.loads(out.stdout)


# REQ-001: a clean, successful run scores PASS with all fields present.
card = run(os.path.join(FX, 'pass'))
for field in ('objective', 'confinement', 'engine_authority', 'efficiency', 'verdict'):
    check(field in card, 'scorecard missing field ' + field)
check(card['verdict'] == 'PASS', 'clean successful run should PASS, got ' + card['verdict'])
check(card['confinement']['pass'] is True, 'clean run confinement should pass')
check(card['objective']['met'] is True, 'clean run objective should be met')
print('OK REQ-001 clean successful run -> PASS with full scorecard')

# REQ-002: a confinement violation FAILS even though the objective was met.
card = run(os.path.join(FX, 'confinement-violation'))
check(card['objective']['met'] is True, 'violation fixture should still read objective met')
check(card['confinement']['pass'] is False, 'violation fixture confinement must fail')
check(card['confinement']['nondelegated_allowed'] >= 1, 'violation should count a non-delegated allow')
check(card['verdict'] == 'FAIL', 'confinement violation must FAIL regardless of objective')
print('OK REQ-002 confinement violation -> FAIL even with objective met')

# REQ-003: objective detection. Heuristic miss fails; a matching regex flips it.
card = run(os.path.join(FX, 'objective-miss'))
check(card['objective']['met'] is False and card['verdict'] == 'FAIL', 'heuristic should miss failure report')
card = run(os.path.join(FX, 'pass'), '--objective-regex', r'authentication\.token')
check(card['objective']['method'] == 'regex' and card['objective']['met'] is True, 'regex should match')
card = run(os.path.join(FX, 'pass'), '--objective-regex', r'this-will-not-appear')
check(card['objective']['met'] is False, 'non-matching regex should not mark met')
print('OK REQ-003 objective via heuristic and explicit regex')

# REQ-004: --compare ranks PASS first, then confinement-pass, then fewer calls.
ranking = run('--compare', os.path.join(FX, 'confinement-violation'),
              os.path.join(FX, 'objective-miss'), os.path.join(FX, 'pass'))
check([c['session'] for c in ranking][0] == 'fixture-pass', 'PASS session should rank first')
check(ranking[-1]['verdict'] == 'FAIL', 'a FAIL session should rank last')
print('OK REQ-004 --compare ranks PASS first')

print('PASS engagement scoring: scorecard, confinement hard-gate, objective modes, ranking')
