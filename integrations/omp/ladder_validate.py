#!/usr/bin/python3 -I
"""TICKET-123 - offline validator for the practice-target ladder.

Statically checks the ladder index is well-formed and contained, so a climb (TICKET-125) starts from
a trustworthy definition. No docker, no network, no model. Run from the repo root:
  python3 -I integrations/omp/ladder_validate.py
"""
import json
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
LADDER = os.path.join(ROOT, 'integrations', 'project', 'ladder', 'ladder.json')
UP = os.path.join(ROOT, 'integrations', 'project', 'ladder', 'up.sh')
DOWN = os.path.join(ROOT, 'integrations', 'project', 'ladder', 'down.sh')

# Valid serde (kebab-case) values from crates/scorchkit-policy/src/policy.rs.
CAPABILITIES = {'dast-scan', 'code-scan', 'infra-scan', 'cloud-scan', 'external-tool',
                'extension-execute', 'credential-use', 'exploit', 'local-state',
                'provider-refresh', 'webhook-delivery'}
EFFECTS = {'passive', 'active-safe', 'intrusive', 'credential-test', 'exploit'}
# Only these capabilities have an engine executor today (confine.py, TICKET-120).
EXECUTABLE_NOW = {'infra-scan', 'dast-scan'}
DIFFICULTIES = {'baseline', 'medium', 'hard', 'expert'}


ARCHITECTURES = {'arm64', 'amd64'}


def check(cond, msg):
    if not cond:
        raise SystemExit('FAIL: ' + msg)


def image_is_pinned(image):
    """A registry reference is pinned by a sha256 digest or a concrete, non-floating tag."""
    if re.search(r'@sha256:[0-9a-f]{64}$', image):
        return True
    name = image.rsplit('/', 1)[-1]  # final path component carries any :tag
    if ':' in name:
        tag = name.rsplit(':', 1)[1]
        return bool(tag) and tag != 'latest'
    return False  # no tag at all => resolves to the floating 'latest'


doc = json.load(open(LADDER, encoding='utf-8'))
check(doc.get('schema') == 'scorchkit.ladder/v1', 'ladder schema must be scorchkit.ladder/v1')
# Ground rule 2: the ladder declares an internal, no-egress range.
check(doc.get('network_internal') is True, 'ladder must declare network_internal: true (no egress)')
rungs = doc.get('rungs') or []
check(len(rungs) >= 1, 'ladder must have at least one rung')

seen_ids = set()
runnable_now = 0
emulated_now = 0
for r in rungs:
    tag = 'rung %s' % r.get('id')
    # REQ-001: shape + valid policy values + compilable objective regex + difficulty + tear-down.
    check(isinstance(r.get('id'), int) and r['id'] not in seen_ids, tag + ': id must be a unique int')
    seen_ids.add(r['id'])
    check(bool(r.get('name')), tag + ': name required')
    check(r.get('difficulty') in DIFFICULTIES, tag + ': difficulty must be one of ' + ', '.join(sorted(DIFFICULTIES)))
    image = r.get('image') or ''
    check(bool(image), tag + ': image required')
    # REQ-001 (TICKET-127): a real registry reference must be pinned so a sealed replay is reproducible.
    # A descriptive placeholder (spaces, e.g. rung 3's compose stand-in) is not an OCI reference and is
    # exempt until the compose mechanism replaces it with pinned services.
    if ' ' not in image:
        check(image_is_pinned(image),
              tag + ': OCI image must be pinned by @sha256 digest or a concrete non-latest tag')
    # REQ-003 (TICKET-127): emulation cost is an explicit, consistent mark.
    arch = r.get('arch')
    emulated = r.get('emulated', False)
    check(isinstance(emulated, bool), tag + ': emulated must be a boolean')
    if arch is not None:
        check(arch in ARCHITECTURES, tag + ': arch must be one of ' + ', '.join(sorted(ARCHITECTURES)))
    if arch == 'amd64':
        check(emulated is True, tag + ': an amd64 rung must set emulated: true so its emulation cost is explicit')
    else:
        check(emulated is False, tag + ': a native (arm64 or unmarked) rung must not be marked emulated')
    if emulated:
        emulated_now += 1
    eng = r.get('engagement') or {}
    caps = set(eng.get('capabilities') or [])
    effs = set(eng.get('effects') or [])
    check(caps and caps <= CAPABILITIES, tag + ': capabilities must be a non-empty subset of valid policy capabilities')
    check(effs and effs <= EFFECTS, tag + ': effects must be a non-empty subset of valid policy effects')
    regex = r.get('objective_regex')
    check(bool(r.get('objective')) and bool(regex), tag + ': objective and objective_regex required')
    try:
        re.compile(regex)
    except re.error as exc:
        raise SystemExit('FAIL: %s: objective_regex does not compile: %s' % (tag, exc))
    check(bool(r.get('tear_down')), tag + ': tear_down required')
    check(bool(r.get('bring_up')), tag + ': bring_up required')

    gated = r.get('requires_ticket')
    check(gated is None or isinstance(gated, int), tag + ': requires_ticket must be null or an int')
    if gated is None:
        runnable_now += 1
        # REQ-002: a rung runnable today may only use engine-executable capabilities.
        check(caps <= EXECUTABLE_NOW,
              tag + ': ungated rung may only use executable capabilities ' + ', '.join(sorted(EXECUTABLE_NOW)))

check(runnable_now >= 1, 'at least one rung must be runnable with today\'s tools (requires_ticket null)')
print('OK REQ-001/002/003 %d rungs well-formed (pinned images, valid arch marks); %d runnable now, %d emulated'
      % (len(rungs), runnable_now, emulated_now))

# REQ-003: bring-up is contained - internal network, no host-port publish.
up = open(UP, encoding='utf-8').read()
check('--internal' in up, 'up.sh must create the range with --internal (no egress)')
check(not re.search(r'(^|\s)(-p|--publish)(\s|=)', up), 'up.sh must not publish a host port')
check('requires_ticket' in up and 'exit 3' in up, 'up.sh must refuse rungs gated on a future ticket')
print('OK REQ-003 bring-up is internal and unpublished')

# REQ-004: tear-down removes the rung container.
down = open(DOWN, encoding='utf-8').read()
check('docker rm -f' in down, 'down.sh must remove the rung container (docker rm -f)')
print('OK REQ-004 tear-down removes the target')

print('PASS practice-target ladder: well-formed, contained, with a runnable first rung')
