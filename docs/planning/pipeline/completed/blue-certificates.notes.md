---
title: Review expiry dates on supplied public certificates — notes
pipeline_id: c91e0cb5-e430-4aa9-ae8c-5664ff7f3612
---

# Review expiry dates on supplied public certificates — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. Doctor and status showed no active pipeline before creation. The prior post-archive receipt matched. Read the B10 scope and selection rules, ledger architecture, time crate and lineage checks. The standalone adapter provides no date operation. Direct execution of /usr/bin/openssl version in the pinned worker with networking and pulls disabled returned executable absent. Reuse the repository library, explicit review clock and existing scoped examination and receipt.
- Confirmed B11 under the operator’s explicit overnight decision delegation. Carry all 3 acceptance cases forward. Limit execution to fictional projects, disposable storage and approved local tooling. No provider turn, deployment or publication.

## Phase 2 — Design

- Design confirmed under the same delegation. Add a certificates criterion and bounded public date reader to runtime/src/ledger/examine with a locked x509-parser runtime dependency. Authorize CONFIG in managed policy, brief and installer/managed.py. Reject mixed, multiple, private, malformed, extra, oversized and changed documents. Bind to deployment using the accepted project snapshot. Use inclusive validity endpoints and an inclusive warning threshold. Store only dates, states, declared scope, digests and tool identity. Exercise boundaries, wrong role and scope, restart, audit, fixed clock changes and changed certificates through installed CLI and MCP in tests/certificates.py. No other effects or schema migration. Roll back using the previous kit and its preserved project volume. Update the kit version, guide and policy.

## Phase 3 — Implement

- Added a pinned CONFIG certificates criterion and registered it in the managed launcher, policy, selection, brief, CLI and MCP path. The Rust reader accepts one DER certificate or a single bounded CERTIFICATE PEM. It checks the document envelope and parsed dates, consumes no extension contents and returns no name, bytes or trust decision. Validity endpoints and the warning threshold are inclusive. The explicit reference second is independent of the service clock that enforces authorization.
- Shared B10 deployment checks and the footprint label validator. A replacement release leaves the original citation visible to its authenticated manager as stale. Each changed input or clock needs its own approved question. Added two fictional self-issued public fixtures with no saved keys and installed tests/certificates.py. Locked x509-parser 0.16.0 (MIT OR Apache-2.0, same registry checksum as the workspace) into candidate 1.3.11. No new worker, external process or live network effect.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness and integrity, independent | At the final representable date, the proposed next second could not be selected. | Low | Shared one maximum and omit the unrepresentable transition. Added a public fixture at the exact endpoint and a warning longer than the lifetime. |
| 2 | Policy, independent | Assignment, selected file, deployment linkage, privacy and scope conform. | Info | Keep date-only proof. Synthetic private markers and changed files exercise refusal. |
| 3 | Simplification, independent | The allowed profile list was repeated in grant and execution. | Low | Use the execution predicate for CONFIG, BUILD and EVIDENCE grants. Keep their distinct inventory permission. |
| 4 | Integrity, independent | Missing deployment linkage and a subject omitted from the build lacked direct certificate cases. | Low | Added both to the installed rehearsal. |
| 5 | Local review | The selected digest and DER fingerprint have different purposes. The first run confirmed that the same public DER and PEM reference match and a replacement changes the certificate digest. | Info | Retain both bounded identifiers and the approved instant. |

## Phase 4 — Validate

- Personally ran `managed examine --allow certificates --question evidence --input FILE --authority OWNER --parent HEAD --request-id ID` on a disposable QA deployment with the first public fixture and a two-day window. Expected the threshold to be inclusive. Seconds 1829297443, 1829297444 and 1829470245 returned current, expiring_soon and expired respectively, with distinct citations and identical results via assignment_brief. A two-certificate bundle returned invalid_public_certificate and no proof.
- Rebuilt the ARM64 1.3.11 candidate, verified every checksum and recorded archive SHA-256 5ee4bd2d7cd6bb59664265f5da2b7aa3d4ae8391a1fb59a904f96f0f4405ae34. Rust formatting, runtime and core Clippy, installed certificates, configuration and managed suites passed. The final date suite includes the maximum UTC second, an interval longer than the lifetime and both absent and mismatched build associations. The distribution suite passed with its synthetic loopback OMP rehearsal, restart, upgrade and rollback.
- All 14 selected fast checks passed. The pinned Kali executable was absent. The working reader is in the service. No live endpoint, real provider, native AMD64, trust or publication claim.

## Phase 5 — Complete

- The unmodified DIFF gate passed 21 checks without skips, including 64.25% workspace line coverage. The pipeline verified the receipt on the validation transition.
- Updated the candidate guide, change log, policy, roadmap, baseline and knowledge register. Verified date boundaries, certificate and deployment changes, mixed input rejection, redacted history and restart with fictional public fixtures.
- Submitted AAR-105. Close with the repository pipeline and run the full gate again after archival. The local 1.3.11 kit remains unpublished.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | The last UTC second could advertise an unusable follow-up. | Adding a second exceeded the plan domain. | Only return representable transitions. | Exercise year 9999 through a real installed client. |
