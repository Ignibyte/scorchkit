# PR-scorchkit-session-single-shot-accountability-001

**Prevention rule.** Keep the red `web_request` worker a single-shot, stateless HTTP probe: one
request in, one bounded response out, and **one ledger entry per request**. Multi-step and
session-authenticated flows are achieved by the operator carrying its own state — it reads what the
target returns (e.g. a `Set-Cookie` header or a token in the body) and sets a `Cookie`/`Authorization`
header on the next request. The worker must therefore keep the framing headers it owns reserved
(Host, Content-Length, Connection, Transfer-Encoding) while leaving `Cookie`/`Authorization` to the
caller, and must not grow a cookie jar or automatic redirect following.

**Why.** A "stateful session" tool that keeps cookies and follows redirects would execute several
HTTP actions inside one tool call, collapsing them into a single ledger entry. That is more
capability with less accountability — exactly what ground rule 4 says to stop and flag. The
single-shot design makes every request independently authorized (its own `effect`) and independently
recorded, so the ledger stays a faithful, per-action account of what the operator did.

**How to apply.** Do not add a cookie-jar/redirect tool to raise a target's difficulty; harder
targets are reachable by composing more single-shot requests. If a genuinely new offensive
capability is warranted, add it only as a bounded, engine-gated, per-call-ledgered worker that brings
its own accountability. Guarded offline by `integrations/omp/web_session_capability.py`.

Source: TICKET-124 (reframed from "red-tool-catalogue-growth" per ground rule 4).
