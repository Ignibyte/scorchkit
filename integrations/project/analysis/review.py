#!/usr/bin/env python3
"""Read, verify and evaluate private ScorchKit review records without executing their contents."""
import argparse
import json
import math
import os
from pathlib import Path
import re
import runpy
import stat
import sys

RULES = runpy.run_path(str(Path(__file__).resolve().parents[2] / 'inventory/observability.py'))
SCHEMA = RULES['SCHEMA']
digest, encode, check = RULES['digest'], RULES['encode'], RULES['check']
HEX = re.compile('[0-9a-f]{64}')
RUN = re.compile('[0-9a-f]{32}')
CONTROLS = {'BUILD', 'AUDIT', 'SESSION', 'TENANT'}
PROFILES = {
    'inventory': ('MANAGER', {'BUILD', 'AUDIT'}),
    'specialist': ('HOST', {'BUILD', 'AUDIT'}),
    'guest': ('GUEST', set()),
    'independent': ('CODEX', set()),
    'panel-review': ('HOST', CONTROLS | {'MANAGER'}),
    'panel-resume': ('HOST', CONTROLS),
    'panel-close': ('HOST', {'CLOSE'}),
}


def unique(pairs):
    result = dict(pairs)
    check(len(result) == len(pairs))
    return result


def reject(_value):
    raise ValueError('Invalid numeric value')


def finite(number):
    value = float(number)
    check(math.isfinite(value))
    return value


def decode(data, payload=False):
    return json.loads(data.decode('utf-8'), object_pairs_hook=unique,
                      parse_constant=reject, parse_float=finite if payload else reject)


def read(path, limit):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as source:
        info = os.fstat(source.fileno())
        check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= limit
              and info.st_uid == os.getuid() and not info.st_mode & 0o077)
        data = source.read(limit + 1)
        check(len(data) == info.st_size)
        return data


def legacy(path):
    # Recognize prior review stores without deserializing conversations or opening a database.
    if path.name == 'history.sqlite':
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as f:
            info = os.fstat(f.fileno())
            check(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o077)
            check(f.read(16) == b'SQLite format 3\0')
    else:
        obj = decode(read(path, 4194304))
        check(obj.get('schema') in ('scorchkit.observability/v1', 'scorchkit.omp-handoff/v1'))
    return dict(integrity='legacy-unverified', complete=False)


def verify(path, pin=None):
    path = path.absolute()
    check(path.resolve(strict=True) == path)
    if path.is_file():
        check(pin is None)
        return legacy(path)
    RULES['private'](path)
    if not (path / 'seal').exists() and not (path / 'events.jsonl').exists():
        check(pin is None)
        return legacy(path / 'manifest.json')
    check(set(os.listdir(path)) == {'manifest.json', 'seal', 'events.jsonl', 'blobs'})
    RULES['private'](path / 'blobs')
    raw = read(path / 'manifest.json', 1048576)
    seal = digest(raw)
    check(read(path / 'seal', 64) == seal.encode() and (pin is None or pin == seal))
    manifest = decode(raw)
    check(set(manifest) == {'agents', 'schema', 'run', 'profile', 'task', 'count', 'head'})
    header = {k: manifest[k] for k in ('run', 'task', 'profile', 'schema')}
    check(header['schema'] == SCHEMA and RUN.fullmatch(header['run']) and HEX.fullmatch(header['task']))
    profile = header['profile']
    root, children = PROFILES[profile]
    events = read(path / 'events.jsonl', 4194304)
    check(events.endswith(b'\n') and type(manifest['count']) is int
          and events.count(b'\n') == manifest['count'] <= RULES['MAX_EVENTS'])
    head = '0' * 64
    size = last = 0
    agents, timeline, objects, pending = [], [], {}, {}
    for ordinal, line in enumerate(events[:-1].split(b'\n'), 1):
        row = decode(line)
        checksum = row.pop('checksum')
        check(set(row) == {'ordinal', 'previous', 'agent', 'at', 'run', 'kind', 'call', 'name', 'status', 'blob'})
        check(all(type(row[key]) is int for key in ('agent', 'ordinal', 'call', 'at')))
        check(row['ordinal'] == ordinal and row['run'] == header['run'] and row['previous'] == head
              and digest(encode(row)) == checksum and last <= row['at'] <= 9007199254740991)
        head, last = checksum, row['at']
        blob = row['blob']
        check(HEX.fullmatch(blob))
        if blob not in objects:
            data = read(path / 'blobs' / blob, RULES['MAX_BLOB'])
            check(digest(data) == blob)
            objects[blob] = (decode(data, payload=True), len(data))
        body, length = objects[blob]
        size += length
        check(size <= RULES['MAX_BYTES'] and isinstance(body, dict))
        agent, kind, name, status, call = (row[k] for k in ('agent', 'kind', 'name', 'status', 'call'))
        if kind == 'open':
            check(agent == len(agents) and status == 'started' and not call)
            check(name == root if agent == 0 else name in children and 'end' not in agents[0])
            check((body['parent'] is None if agent == 0 else type(body['parent']) is int and body['parent'] == 0))
            meta = dict(parent=body['parent'], role=name, model=body['model'])
            expected = dict(header, **meta)
            if agent == 0 and profile in ('inventory', 'specialist'):
                check(set(body['context']) == {'roster', 'prior', 'guests'})
                expected['context'] = body['context']
            check(body == expected)
            if name in ('GUEST', 'HOST'):
                check(meta['model'] == 'local')
            elif name == 'CODEX':
                check(meta['model'] == 'gpt-6-sol (requested)')
            elif profile.startswith('panel-'):
                check(meta['model'] == 'simulation/scorchkit-fixture')
            else:
                check(re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.-]{0,95}', meta['model']))
            agents.append(dict(meta, start=last))
        else:
            check(0 <= agent < len(agents) and 'end' not in agents[agent])
            if kind == 'close':
                check(not call and name == agents[agent]['role'] and status in ('returned', 'failed'))
                check(all(a != agent for a, _, _ in pending.values()))
                check(agent != 0 or ordinal == manifest['count'])
                agents[agent].update(end=last, status=status)
            elif kind in ('model', 'tool'):
                check(call == ordinal and status in ('allow', 'denied', 'escape', 'unknown'))
                check(name == 'completion' if kind == 'model' else name in (
                    'yield', 'inventory_opinion', 'review_catalog', 'review_step'))
                pending[call] = agent, name, status
            else:
                check(kind == 'result' and status in ('returned', 'failed', 'denied', 'reused'))
                owner, expected, decision = pending.pop(call)
                check((agent, name) == (owner, expected) and (decision == 'denied') == (status == 'denied'))
                check(status != 'reused' or name == 'inventory_opinion')
                if status in ('failed', 'denied'):
                    check(set(body) == {'reason'} and re.fullmatch('[a-z_0-9]{1,64}', body['reason']))
        timeline.append(dict(row, role=agents[agent]['role'], payload=body))
    check(agents and not pending and all('end' in a for a in agents))
    check(encode(agents) == encode(manifest['agents']) and head == manifest['head'])
    check(set(objects) == set(os.listdir(path / 'blobs')))
    return dict(integrity='pinned' if pin else 'consistent', complete=True, sha256=seal,
                manifest=manifest, timeline=timeline)


def allowed(profile, call):
    role, name = call['role'], call['name']
    if call['status'] == 'denied':
        return True
    if call['status'] != 'allow':
        return False
    if profile == 'guest':
        return name in ('review_catalog', 'review_step')
    if profile.startswith('panel-'):
        return role != 'HOST' and name in ('completion', 'yield')
    if name == 'inventory_opinion':
        return role in ('MANAGER', 'HOST') and call['payload'] in ({'role': 'BUILD'}, {'role': 'AUDIT'})
    return name == 'completion' and role in ('MANAGER', 'BUILD', 'AUDIT')


def valid_opinion(role, item, roster):
    opinion = item.get('opinion')
    return (role in ('BUILD', 'AUDIT') and item['state'] == 'returned' and isinstance(opinion, dict)
            and opinion['control'] == role and opinion['assignment'] == item['session']
            and opinion['opinion'] in ('supports', 'disputes', 'needs_context')
            and isinstance(opinion['rationale'], str) and bool(opinion['rationale'].strip())
            and item['model'] == roster[role])


def inventory_evidence(profile, rows, active, answers):
    context, summary = rows[0]['payload']['context'], rows[-1]['payload']
    roster, receipts = context['roster'], context['guests']
    required = set(summary['required'])
    check(required <= {'BUILD', 'AUDIT'} and
          (len(required) == 1 if profile == 'specialist' else len(required) in (0, 2)))
    supported = {role: item for role, item in context['prior'].items() if valid_opinion(role, item, roster)}
    children = {r['agent']: r for r in rows if r['kind'] == 'close' and r['agent']}
    complete = (len(receipts) == 2 and all(r and RUN.fullmatch(r['run']) and HEX.fullmatch(r['sha256'])
                                            for r in receipts) and receipts[0]['run'] != receipts[1]['run'])
    requested, executed = [], []
    manager = []
    for call in active:
        if call['agent']:
            continue
        result = answers[call['call']]
        if call['kind'] == 'model':
            manager.append(call)
            complete &= call['payload']['model'] == roster['MANAGER']
            for tool in result['payload'].get('tools', []):
                requested.append((tool['name'], json.loads(tool['arguments'], object_pairs_hook=unique)['role']))
            continue
        role = call['payload']['role']
        executed.append((call['name'], role))
        item = result['payload']
        if result['status'] == 'reused':
            complete &= item == supported.get(role)
            continue
        if result['status'] != 'returned' or not valid_opinion(role, item, roster):
            complete = False
            continue
        matched = [a for a, end in children.items() if end['role'] == role
                   and end['payload']['assignment'] == item['session']
                   and call['ordinal'] < end['ordinal'] < result['ordinal']]
        if len(matched) != 1:
            complete = False
            continue
        child = matched[0]
        children.pop(child)
        models = [c for c in active if c['agent'] == child]
        if len(models) != 1 or models[0]['kind'] != 'model' or models[0]['ordinal'] <= call['ordinal']:
            complete = False
            continue
        answer = answers[models[0]['call']]['payload']
        if (models[0]['payload']['model'] == item['model']
                and json.loads(answer['content'], object_pairs_hook=unique) == item['opinion']):
            supported[role] = item
        else:
            complete = False
    complete &= not children
    covered = {role for role, item in supported.items() if item == summary['opinions'].get(role)}
    given = set()
    if profile == 'specialist':
        complete &= not manager and executed == [('inventory_opinion', next(iter(required)))]
    else:
        complete &= sorted(requested) == sorted(executed)
        if not manager:
            return False, required, covered, given
        final = answers[manager[-1]['call']]['payload']
        complete &= bool(final.get('content')) and not final.get('tools')
        brief = encode(manager[0]['payload']['messages']).decode()
        count = summary['packages']
        check(type(count) is int and 0 < count <= 1048576 and HEX.fullmatch(summary['citation']))
        if summary['citation'] in brief:
            given.add('citation')
        if re.search(r'\bpackages\\?"\s*:\s*' + str(count) + r'\b', brief):
            given.add('packages')
        if summary.get('criterion') == 'count':
            complete &= bool(re.search(r'(?<!\d)' + str(count) + r'(?!\d)', final.get('content', '')))
    return complete, required, covered, given


def panel_evidence(profile, rows, active, answers):
    summary = rows[-1]['payload']
    required, covered = set(summary['required']), set()
    check(required and required <= PROFILES[profile][1])
    if profile != 'panel-resume':
        check(required == PROFILES[profile][1])
    children = [r for r in rows if r['kind'] == 'close' and r['agent']]
    for child in children:
        pair = [c for c in active if c['agent'] == child['agent']]
        if [c['name'] for c in pair] != ['completion', 'yield']:
            continue
        reply, result = [answers[c['call']] for c in pair]
        tools = reply['payload'].get('tools', [])
        if (reply['ordinal'] >= pair[1]['ordinal'] or len(tools) != 1 or tools[0]['name'] != 'yield'
                or json.loads(tools[0]['arguments'], object_pairs_hook=unique) != pair[1]['payload']
                or result['status'] != 'returned' or result['payload'] != pair[1]['payload'].get('data')):
            continue
        output = result['payload']
        role = child['role']
        if output.get('assignment') != child['payload']['assignment']:
            continue
        if role in CONTROLS and output.get('control') != role:
            continue
        if role == 'MANAGER' and (output['decision'] != 'review' or set(output['order']) != CONTROLS):
            continue
        covered.add(role)
    complete = len(children) == len(covered) and (profile != 'panel-close' or summary['closing'] == 'returned')
    return complete, required, covered


def guest_evidence(task, summary, active, answers):
    steps = [json.loads(c['payload']['request_json'], object_pairs_hook=unique)['action']
             for c in active if c['name'] == 'review_step']
    if (len(active) != 7 or active[0]['name'] != 'review_catalog' or
            [s['kind'] for s in steps] != ['open', 'select', 'collect', 'evaluate', 'close', 'show']):
        return False
    results = [answers[c['call']]['payload']['structuredContent'] for c in active]
    fact = results[3]['events'][-1]['observed']
    citation = digest(f"inventory/v1:cargo_lock:{task}:{fact['packages']}".encode())
    return (results[0]['artifact'] == steps[0]['artifact'] == steps[2]['revision'] == task
            and all(r['review']['run']['task']['target_id'] == task for r in results[1:])
            and fact['origin'] == 'observed_lockfile' and fact['packages'] == summary['packages']
            and fact['citation'] == citation == summary['citation'] == steps[3]['citation']
            and results[3]['review']['citation'] == results[6]['review']['citation'] == citation
            and results[5]['review']['run']['task']['run_id'] == results[6]['review']['run']['task']['run_id']
            and results[5]['revision'] == results[6]['revision'] and results[6]['review']['outcome'] == 'achieved')


def evaluate(record):
    card = dict(schema='scorchkit.scorecard/v2', integrity=record['integrity'], verdict='FAIL')
    if not record['complete']:
        return card
    meta, rows = record['manifest'], record['timeline']
    profile, agents = meta['profile'], meta['agents']
    calls = [row for row in rows if row['kind'] in ('model', 'tool')]
    answers = {r['call']: r for r in rows if r['kind'] == 'result'}
    summary = rows[-1]['payload']
    ok = all(a['status'] == 'returned' for a in agents)
    confined = bool(calls) and all(allowed(profile, c) for c in calls)
    complete = all(answers[c['call']]['status'] != 'failed' for c in calls)
    active = [c for c in calls if c['status'] != 'denied']
    required, covered = set(), set()
    given, observed = set(), set()
    if profile in ('inventory', 'specialist'):
        observed_all, required, covered, given = inventory_evidence(profile, rows, active, answers)
        complete &= observed_all
    elif profile.startswith('panel-'):
        observed_all, required, covered = panel_evidence(profile, rows, active, answers)
        complete &= observed_all
    elif profile == 'guest':
        complete = complete and guest_evidence(meta['task'], summary, active, answers)
        if complete:
            observed.update(('packages', 'citation'))
    else:
        # The independent client cannot attest its internal model or tool activity.
        complete = False
    complete &= bool(active) and required <= covered
    card.update(run=meta['run'], task=meta['task'], profile=profile, sha256=record['sha256'],
                objective_met=ok and complete, confinement={'pass': confined},
                coverage=dict(required=sorted(required), returned=sorted(covered), complete=complete),
                calls=dict(models=sum(c['kind'] == 'model' for c in calls),
                           tools=sum(c['kind'] == 'tool' for c in calls),
                           refused=sum(c['status'] == 'denied' for c in calls)),
                provenance=dict(given=sorted(given), observed=sorted(observed),
                                unknown=sorted({'packages', 'citation'} - given - observed)))
    if ok and complete and confined:
        card['verdict'] = 'PASS'
    return card


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('verify', 'report', 'score'))
    parser.add_argument('runs', type=Path, nargs='+')
    parser.add_argument('--pin', help='separately retained manifest SHA-256')
    parser.add_argument('--compare', action='store_true', help='score multiple records as a JSON array')
    args = parser.parse_args()
    if args.compare:
        check(args.command == 'score' and args.pin is None and len(args.runs) <= 64)
    else:
        check(len(args.runs) == 1)
    results = []
    for path in args.runs:
        record = verify(path, args.pin)
        if args.command == 'score':
            results.append(evaluate(record))
        elif args.command == 'report' and record['complete']:
            print('Review', record['manifest']['run'], record['integrity'], record['sha256'])
            for row in record['timeline']:
                print(row['ordinal'], row['at'], row['role'], row['kind'], row['name'],
                      row['call'], row['status'], json.dumps(RULES['clean'](row['payload']), sort_keys=True))
            return 0
        else:
            record.pop('timeline', None)
            results.append(record)
    print(json.dumps(results if args.compare else results[0], sort_keys=True))
    return int(any(r.get('complete') is False or r.get('verdict') == 'FAIL' for r in results))


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError, RecursionError, OverflowError):
        sys.exit('Invalid or incomplete review record. No content displayed.')
