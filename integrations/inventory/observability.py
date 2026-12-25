"""Private v2 review records. No provider, command or network access."""
import hashlib
import json
import os
import re
import stat
import threading
import time
import uuid

SCHEMA = 'scorchkit.observability/v2'
MAX_BLOB = 16 * 1024 * 1024
MAX_BYTES = 96 * 1024 * 1024
MAX_EVENTS = 4096
MASK = '[redacted]'
FIELD = re.compile(r'(?i)(?:authorization|cookie|password|passwd|secret|credential|api[-_ ]?key|'
                   r'private[-_ ]?key|access[-_ ]?token|refresh[-_ ]?token|session[-_ ]?token|'
                   r'^token$|^headers$|^provider_metadata$|^reasoning(?:_content)?$)')
ASSIGNMENT = re.compile(
    r'''(?ix)\b(?:authorization|(?:set-)?cookie|password|passwd|secret|credentials?|'''
    r'''(?:[\w-]+[_-])?api[-_ ]?key|(?:access|refresh|session)?[-_ ]?token)'''
    r'''["']?\s*[:=]\s*(?:(?:bearer|basic)\s+)?(?:"[^"]*"|'[^']*'|[^\s,;}]+)''')
PRIVATE = re.compile(r'''(?i)\b(?:bearer|basic)\s+[^\s,"']+|\b(?:sk-|gh[pousr]_)[\w-]{12,}|'''
                     r'''(?:~|/(?:Users|home|tmp|private|var|opt|Volumes|root))(/[^\s"'<>]*)''')
HEADER = re.compile(r'(?i)\b(?:authorization|(?:set-)?cookie)\s*[:=][^\r\n]*')
PEM = re.compile(r'-----BEGIN [^-]*PRIVATE KEY-----.*?(?:-----END [^-]*PRIVATE KEY-----|\Z)', re.S)


def check(condition):
    if not condition:
        raise ValueError('Invalid private review record.')


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encode(value):
    return json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True,
                      separators=(',', ':')).encode('utf-8')


def clean(value, secrets=()):
    """Normalize sensitive fields and unstructured text before an object acquires an identity."""
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            safe = clean(key, secrets)
            check(safe not in result)
            result[safe] = MASK if FIELD.search(key) else clean(item, secrets)
        return result
    if isinstance(value, list):
        return [clean(item, secrets) for item in value]
    if not isinstance(value, str):
        return value
    for secret in secrets:
        if secret:
            value = value.replace(secret, MASK)
    if value.lstrip().startswith(('{', '[')) and value != MASK:
        try:
            obj = json.loads(value)
        except (ValueError, RecursionError):
            pass
        else:
            sanitized = clean(obj, secrets)
            if sanitized != obj:
                return encode(sanitized).decode()
    value = PEM.sub(MASK, value)
    value = HEADER.sub(MASK, value)
    value = ASSIGNMENT.sub(MASK, value)
    return PRIVATE.sub(MASK, value)


def private(path):
    info = path.lstat()
    check(path.resolve() == path and stat.S_ISDIR(info.st_mode) and
          info.st_uid == os.getuid() and not info.st_mode & 0o077)


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def publish(path, data):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), 'wb') as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    sync_dir(path.parent)


class Record:
    """A single writer owns the call order across all agents in this invocation."""
    def __init__(self, base, profile, task, secrets=()):
        private(base)
        root = base / 'observability'
        root.mkdir(mode=0o700, exist_ok=True)
        private(root)
        self.run = uuid.uuid4().hex
        self.path = root / self.run
        self.path.mkdir(mode=0o700)
        (self.path / 'blobs').mkdir(mode=0o700)
        self.lock = threading.RLock()
        self.secrets = set(secrets)
        self.agents = []
        self.pending = set()
        self.objects = set()
        self.count = self.size = self.last = 0
        self.head = '0' * 64
        self.failed = False
        self.manifest = dict(schema=SCHEMA, profile=profile, task=task, run=self.run, agents=self.agents)
        check(re.fullmatch('[a-f0-9]{64}', task))
        publish(self.path / 'events.jsonl', b'')
        sync_dir(root)
        sync_dir(base)

    def _append(self, agent, kind, name, status, payload, call=0):
        check(not self.failed)
        # Only a complete durable append permits another dispatch.
        self.failed = True
        check(self.count < MAX_EVENTS)
        private(self.path)
        private(self.path / 'blobs')
        data = encode(clean(payload, self.secrets))
        self.size += len(data)
        check(len(data) <= MAX_BLOB and self.size <= MAX_BYTES)
        blob = digest(data)
        if blob not in self.objects:
            publish(self.path / 'blobs' / blob, data)
            self.objects.add(blob)
        self.count += 1
        at = self.last = max(self.last, time.time_ns() // 1000000)
        row = dict(agent=agent, at=at, blob=blob, call=call, kind=kind, name=name,
                   ordinal=self.count, previous=self.head, run=self.run, status=status)
        self.head = row['checksum'] = digest(encode(row))
        fd = os.open(self.path / 'events.jsonl', os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'ab') as f:
            info = os.fstat(fd)
            check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
                  info.st_uid == os.getuid() and not info.st_mode & 0o077)
            f.write(encode(row) + b'\n')
            f.flush()
            os.fsync(f.fileno())
        self.failed = False
        return at

    def open(self, role, model, parent=None, context=None):
        with self.lock:
            agent = len(self.agents)
            meta = dict(role=role, model=clean(model, self.secrets), parent=parent)
            body = dict(self.header(), **meta)
            if context is not None:
                body['context'] = context
            at = self._append(agent, 'open', role, 'started', body)
            self.agents.append(dict(meta, start=at))
            return agent

    def header(self):
        return {key: value for key, value in self.manifest.items() if key != 'agents'}

    def begin(self, agent, name, args, decision='allow'):
        with self.lock:
            check('end' not in self.agents[agent])
            kind = 'model' if name == 'completion' else 'tool'
            self._append(agent, kind, name, decision, args, self.count + 1)
            handle = agent, name, self.count
            self.pending.add(handle)
            return handle

    def end(self, handle, output, status='returned'):
        with self.lock:
            agent, name, call = handle
            check(handle in self.pending)
            self._append(agent, 'result', name, status, output, call)
            self.pending.remove(handle)

    def close(self, agent, status, summary):
        with self.lock:
            meta = self.agents[agent]
            check('end' not in meta and not any(owner == agent for owner, _, _ in self.pending))
            at = self._append(agent, 'close', meta['role'], status, summary)
            meta.update(end=at, status=status)

    def seal(self):
        with self.lock:
            check(not self.failed and not self.pending and self.agents and all('end' in a for a in self.agents))
            self.failed = True
            self.manifest.update(count=self.count, head=self.head)
            data = encode(self.manifest)
            publish(self.path / 'manifest.json', data)
            pin = digest(data)
            publish(self.path / 'seal', pin.encode('ascii'))
            return dict(run=self.run, sha256=pin)
