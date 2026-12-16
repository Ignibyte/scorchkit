---
title: INTAKE-timestamp-compatibility
status: candidate
created: 2026-12-04
ticket:
pipeline_spec:
---

# Retire chrono while preserving saved review references

## Problem

The storage feature still resolves chrono 0.4.45 through the root package and croner
3.0.1. The default build and its test dependencies are free of both. The all-feature
dependency check reports RUSTSEC-2026-0543. Existing reviews can
refer to records whose identifiers include dates. Changing how a date is written can break
a link to an otherwise identical record.

## Proposed outcome

Retire the remaining dependency while keeping existing reviews, reports and stored records
readable. Record which public Rust fields and constructors change type so library clients
can update without rewriting their saved data.

## Migration order and acceptance

1. **Core records.** Model provenance, analysis records, finding triage, supply-chain
   metadata, scanner observations, path history, scan results and scenario outcome times use
   the shared UTC type. The core crate has retired its chrono dependency. Compare v1 report
   dates and signed elapsed intervals independently, and compare the v1 JSON and identifiers
   with the values captured from the old writers. Triage hashes Unix microseconds, model
   analysis hashes canonical provenance JSON, and verification history hashes a timestamp
   written with the explicit UTC offset. The existing
   [reference identity test](../../../crates/scorchkit-core/tests/review_reference_identity.rs)
   covers all three conventions.
2. **Executor and database callers.** Webhook delivery records, audit events and the
   `WebhookStore` clock parameters now use `scorchkit_time::UtcTimestamp`. Check signed
   time shifts, exact JSON dates and the inclusive PostgreSQL retry and lease cutoffs.
   Job and audit dates and the `JobStore` recovery cutoffs now use the same type. The
   executor's locked dependency tree is free of chrono. Check PostgreSQL lease expiry on
   both sides of the cutoff and reopen archived job revisions with their audit events.
   Run the integration and upgrade/restore tests. A retry of a suppression with a different
   nanosecond must produce a conflict even when its ID and indexed timestamp match.
3. **Scheduler and remaining root callers.** Compare the next occurrence for the cron
   expressions ScorchKit accepts today, including one exactly on a boundary and one that
   has no future occurrence. Preserve existing public report date strings and qualify the
   normal and development dependency graphs. Signed catalog dates, approval history,
   imported HAR evidence and upstream advisory timestamps use the shared RFC 3339 reader.
   Its input rules are stricter than the saved-record reader. Keep fixed-width fields and
   explicit offset separators at these entry points.
   Offline comparisons against croner 4.0.3 and 5.0.1 with Jiff found observable changes
   in both candidates. From `2026-12-31T23:59:59.900001Z`, v1 gives a midnight expression
   the deadline `2027-01-01T00:00:00.900001Z`. Both newer versions give it midnight
   exactly. For a February 29 expression from the same instant, v1 itself drops the
   fraction. Applying a fixed fractional correction to all results would change saved dates.
   Both candidates also assign a date to the previously rejected `0 0 LW * *` expression.
   The [calendar replay fixtures](../../../tests/scan_schedules.rs) capture these cases and
   v1 results for an expired year and an exact boundary. Keep the storage dependency pinned
   pending a migration that preserves the stored results and accepted inputs.
4. **Delivery evidence.** Verify the root and console lockfiles and their active feature
   graphs, run the advisory check, and rerun the repository delivery gate. Track the MCP
   adapter build separately.

The PostgreSQL timestamp bindings already use SQLx’s time codec. Its
[wire compatibility tests](../../../src/storage/findings.rs) retain the signed microseconds
captured from the old driver.
