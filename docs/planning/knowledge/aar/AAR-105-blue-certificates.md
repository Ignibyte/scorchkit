---
aar: AAR-105-blue-certificates
ticket: TICKET-105
pipeline: blue-certificates
status: submitted
opened: 2026-12-22
submitted: 2026-12-22
effectiveness: 5
---

# AAR-105 — Review expiry dates on supplied public certificates

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-configuration-selection-001 | B10 | Limit initial selection and reread identically. |
| PR-scorchkit-review-evidence-ownership-001 | Knowledge index | Associate the certificate with the exact declared deployment and subject. |
| PR-scorchkit-reopen-new-citation-001 | Knowledge index | Reevaluate under a new clock or digest without overwriting the old citation. |

## What happened

The worker lacked the OpenSSL command. An installed ARM64 project used x509-parser 0.16.0 in the service. The same release produced six distinct dated observations. A replacement kept the prior reference. A changed deployment invalidated the old plan. Single DER and PEM inputs identified the same public document.

## Novel findings

A next transition should itself be an admissible review clock. The time after the last second of year 9999 cannot be selected for the next assessment.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|
| BF-scorchkit-certificate-clock-001 | A maximum-date public fixture could produce a next transition outside the permitted time domain. | B11 independent inspection and public rehearsal. |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-certificate-clock-001 | Limit advertised future transitions to representable reference instants and test both endpoints through the installed client. | Every advertised reassessment time must be a valid input to a subsequent plan. |

## Effectiveness

5 out of 5. Independent reviewers identified the endpoint issue and the additional test exercises the final supported UTC second.
