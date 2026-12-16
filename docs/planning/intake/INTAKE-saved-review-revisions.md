---
title: INTAKE-saved-review-revisions
status: candidate
created: 2026-12-04
ticket:
pipeline_spec:
---

# Reopen a named project review and preserve competing edits

## Problem or opportunity

The team API can reopen an encrypted review from its object ID. A reviewer returning to a
project needs to find the latest decision by the investigation's name. Two reviewers working
from the same saved copy also need to know when the other has already published a change.

## Proposed outcome

A reviewer can save a named investigation, close ScorchKit and reopen its last committed
revision. The result includes the original questions, decisions, evidence references and
coverage gaps. Each edit identifies its parent revision. The service can distinguish a retry
of an earlier save from a competing edit to the same parent.

## Candidate EARS requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When an authorized operator saves a review, the service shall associate its name and stable run ID with the authenticated project and engagement. A reader in that scope shall be able to reopen it by name after restart. | Save through the public interface, stop the process, and reopen by name in a new process. Use the same name in a second project and check each result. |
| REQ-002 | When two different edits name the same parent revision, exactly one shall become current. The other writer shall receive a conflict and be able to read the winning revision. | Use two connections and a confirmed database lock. Verify both responses, the revision count and the current revision. |
| REQ-003 | When a client resubmits the same canonical review against the same parent after losing an acknowledgement, the service shall return its original revision, including after a subsequent edit. | Disconnect after commit, publish another edit, then retry the first one. Verify that the latest revision and the total count are unchanged. |
| REQ-004 | When a save is interrupted before commit or fails review validation, the previous revision and its complete history shall remain readable. | Disconnect a writer during its transaction. Separately submit edits that erase an earlier decision, drop a declared coverage key or reopen a question using only previously cited proof. |
| REQ-005 | When a review cites scanner evidence, the service shall bind the selected observation to its project, engagement, finding and scan, then revalidate that binding on reopen. | Seed observations with identical evidence digests in two scans and a second project. Exercise exact selection, ambiguous selection, removal and foreign ownership. |
| REQ-006 | When reading a revision, the service shall verify its recorded schema and identity against its original JSON and check its ownership before returning the review. | Alter the schema, digest, field presence and ownership independently. Check that each request fails without returning a partial review. |
| REQ-007 | When an archived report is used as backing storage, a named revision shall respect its recorded retention deadline. A later upload with the same byte digest shall not revive an expired revision. | Expire and purge the original report, re-upload identical bytes, and check both the old named revision and the newly authorized save. |

## Scope notes

Start with the authenticated team profile, which already binds a project to an engagement.
Implement revision storage, then the save and reopen operations, then the public restart and
concurrency tests. The standalone profile needs a trusted engagement association for historical
observations before it can offer equivalent ownership guarantees.

The ledger remains a review record. Saving or reopening it requires no scanner dispatch.
The existing encrypted report routes remain available for clients that keep snapshot IDs.

The [save-and-resume acceptance cases](../../architecture/artex-clean-room-port.md#acceptance-criteria-for-save-and-resume)
record the database rehearsals. The [snapshot workflow](../../architecture/exploration-ledger.md#save-and-reopen-one-snapshot)
describes the public route available today.
