---
aar: AAR-090-portable-omp
ticket: TICKET-090
pipeline: portable-omp
status: submitted
opened: 2026-12-21
submitted: 2026-12-21
effectiveness: 4
---

# AAR-090 — Ship provider-neutral OMP setup and isolate the console dependency

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-project-context-001 | AAR-089 | Check actual role payloads. |
| PR-scorchkit-inventory-session-001 | AAR-087 | Verify complete provider responses. |

## What happened

The project kit gained editable, provider-neutral setup instructions. The optional console now resolves a physically separate pinned dependency inside build storage. A real prior kit exercised rollback support. A locked-file test verified restoration of both the prior template and original preferences. The installed project retained its two records.

Two local scripted providers exercised all six roles in plain OMP.
The live trial used a separate fictional project in tmux. Native OMP
19.8.4 used the Mac account through an approved Keychain reference.
Blackfrost DeepSeek V4.1 Flash returned the requested checkpoint.
The build and audit reviewers each returned a distinct assignment and
a needs_context opinion. The supplied count of two provided neither
release provenance nor evidence of complete event records.

The report builder edited the expected output and formatter only.
The Docker fixture matched `Inventory total = 2`. The export retained the
original citation. The observation history remained byte-identical.
A fresh tmux server with `omp --continue` restored the checkpoint, both
reviewer assignments, opinions, original citation and author handoff.
Recovery was verified from the restored conversation and session records. A subsequent live response after restart was not confirmed.

## Novel findings

A console build could resolve dependencies while SQLx failed to find its workspace metadata. Verify the dependency workspace itself offline before compiling.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|
| BF-scorchkit-native-signin-001 | Listing a model succeeded when the Keychain request later timed out. | Live OMP trial on this Mac. |
| BF-scorchkit-console-workspace-001 | The dependency resolved but SQLx could not read the incomplete workspace. | First console check using a private source bundle. |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-native-signin-001 | Verify provider, model and terminal reply in the session. Allow the operator to time the system prompt. | Discovery and history recovery do not establish current account access. |
| PR-scorchkit-console-workspace-001 | Verify the exact physical checkout and its offline Cargo metadata before compilation. | SQLx needs workspace metadata outside the direct dependency. |

PR-scorchkit-native-signin-001 and PR-scorchkit-console-workspace-001 are recorded in the knowledge register.

## Effectiveness

4 of 5. Inspection caught incomplete rollback handling before installation.
Real model requests established who reviewed the fixture and who wrote
the tested source. The live test covers one provider on one Mac.
Other accounts and hardware still require their own checks.
