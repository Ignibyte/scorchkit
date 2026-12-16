---
aar: AAR-038-isolated-inventory
ticket: TICKET-038
pipeline: isolated-inventory
status: submitted
opened: 2026-12-16
submitted: 2026-12-16
effectiveness: 4
---

# AAR-038 — Extend managed inventory review and isolate the local client

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-managed-criterion-001 | AAR-037 | Make each counting rule explicit. |
| PR-scorchkit-review-retry-001 | History design | Preserve the accepted revision on retry. |
| PR-scorchkit-agent-functional-proof-001 | Knowledge register | Use a second identity on restart. |
| PR-scorchkit-exploration-requirements-never-grants-001 | AAR-036 | Retain both purpose and current grants. |

## What happened

The first approved local product trial matched three independent counts.
A second reader reopened the decisions. A static client ran the review
inside a private Linux root and reproduced the same citations. Verified
a separate synthetic SPDX import and an unmet outcome for the wrong format.

## Novel findings

Separate the root definition from installation records. In a deployment,
check actual denial of writes, credential access, new processes and sockets
alongside a successful broker read. A unit can start successfully while a
later protected file operation fails.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|
| `BF-scorchkit-protected-reader-profile-001` | The initial broker profile prevented the protected object read. | On the tested Linux host, the generic set-ID restriction denied openat2. Preserve the no-follow read and confine permissions and executable paths separately. |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| `PR-scorchkit-inventory-path-identity-001` | Count installation paths separately from root and workspace definitions. Reject duplicate keys during decoding. | A normal map can erase duplicate paths before the inventory reader sees them. |
| `PR-scorchkit-isolated-client-proof-001` | Exercise a real authorized read and a denied action inside the final client root with the deployed syscall filters. | A service can start while its storage reads fail or its private runtime remains writable. |

## Effectiveness

4 of 5. The previous review and retry rules produced a repeatable product
trial without extending the scanner boundary. Isolation was verified on a
single Linux guest. Other hosts need their own deployment proof.
