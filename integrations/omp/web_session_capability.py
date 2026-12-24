#!/usr/bin/python3 -I
"""TICKET-124 - offline guard: the red web tool must stay a session-capable single-shot probe.

Session/multi-step flows depend on the operator carrying its own state in headers. That only works
while `web.rs` reserves the framing headers it must own (Content-Length, Connection, Transfer-Encoding)
but leaves the routing/auth headers (Host, Cookie, Authorization) to the caller. This guard parses
`reserved()` and fails if that balance ever regresses - so no one silently turns the single-shot probe
into something that either forbids session-carry / vhost routing or bundles state (a cookie jar).
Run from the repo root:
  python3 -I integrations/omp/web_session_capability.py
"""
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
WEB = os.path.join(ROOT, 'integrations', 'defense', 'src', 'web.rs')


def check(cond, msg):
    if not cond:
        raise SystemExit('FAIL: ' + msg)


src = open(WEB, encoding='utf-8').read()

# Isolate the reserved() body: the set of header names the caller may NOT set.
m = re.search(r'fn reserved\([^)]*\)\s*->\s*bool\s*\{(.*?)\n\}', src, re.S)
check(m is not None, 'could not find reserved() in web.rs')
body = m.group(1)
reserved_names = set(re.findall(r'eq_ignore_ascii_case\("([^"]+)"\)', body))

must_reserve = {'content-length', 'connection', 'transfer-encoding'}
missing = must_reserve - reserved_names
check(not missing, 'web.rs must reserve framing headers; missing: ' + ', '.join(sorted(missing)))
print('OK framing headers reserved: ' + ', '.join(sorted(must_reserve)))

# These must stay caller-settable or session-carry / vhost routing breaks.
for name in ('host', 'cookie', 'authorization'):
    check(name not in reserved_names,
          'web.rs must NOT reserve %s (session-carry / vhost routing depends on it)' % name)
print('OK routing/auth headers left to the caller: host, cookie, authorization')

# The probe must stay single-shot: no cookie jar, no automatic redirect following.
low = src.lower()
check('cookiejar' not in low and 'cookie_jar' not in low and 'set_cookie_store' not in low,
      'web.rs must not grow a cookie jar (would bundle requests behind one ledger entry)')
check('location' not in low or 'redirect' not in low,
      'web.rs must not follow redirects automatically (each request stays its own ledger entry)')
print('OK web_request stays a single-shot, per-request-ledgered probe')

print('PASS web session capability: session-carry preserved, no stateful bundling')
