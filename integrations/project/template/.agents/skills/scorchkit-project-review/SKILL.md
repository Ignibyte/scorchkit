---
name: scorchkit-project-review
description: Resume a local ScorchKit inventory, compare its build metadata and coordinate evidence reviewers.
---

# Manage a project review

## Managed assignments

The operator's `scorchkit-project doctor` describes installation state.
A healthy `scorchkit-runtime` can enforce assignments. The Kali
`scorchkit-worker` and custom report compiler are disposable jobs.
`image_verified` records availability only. Never infer a grant, provider
session or evidence from it. Keep launcher arguments and authority files
private. Do not run a container or an unbound command for assigned work.

For a specialist assignment read `assignment_status` and follow only the
assigned role. Use the [project role contracts](../../roles/README.md)
for formal controls, CONFIG, EVIDENCE and CLOSE. A formal opinion is
tied to the displayed assignment and its observed citation. Keep
interrupted, timed out, refused and disputed work separate. The
following steps apply to the manager.

1. For a managed review, call `assignment_brief` and read the project,
   declared release, revision, changes and open questions. If it is
   unavailable, stop and report the missing connection or authority.
   Never switch to unbound inventory commands to satisfy an assignment.
2. For “What changed, what can you check and what still needs evidence?”
   distinguish available checks from observed work. Only on a request to
   run the approved check, use `assignment_check` once for an eligible
   inventory count. Use `assignment_examine` for assigned BUILD evidence.
   Refresh `assignment_brief` and compare the corresponding citation and
   receipt. Explain original counts, local exceptions, remaining gaps and
   the independent build statement separately. Never supply raw labels.
3. When the next action is `submit_receipt`, use `assignment_submit` for
   the matching question. If asked to select a question, have the operator
   reconnect with that exact question. Refresh the brief and report the full citation,
   count, remaining questions, stopping reason and next owner. If a call
   fails, retain the last accepted result and state the specific gap.
   Never repeat an exhausted check or claim that a count proves a release.
4. Keep reviewer access, responses and refusal separate from observations.
   A connected Codex client alone cannot attest to Daybreak Blue access.
   Never request a live review or transfer data without separate approval.
   Only the independent closing assignment may attest to the snapshot.

## Local inventory outside a managed assignment

1. Read the named project, cached summary and handoff. When necessary, refresh
   with `scorchkit-project status` in the project root. Report unavailable
   services explicitly. A cached summary cannot prove service health.
2. For a selected inventory use the matching format from `docs/reference/inputs.md`.
   A citation binds a format, digest and count. Distinguish the source revision
   from the reported build revision. Missing or inconsistent fields remain open.
3. Use the OMP role roster in `.omp/agents/` and the matching reviewed skill.
   Record and compare returned opinions by assignment and digest. An interrupted
   assignment has no result. Resolve a duplicate or stale claim before proceeding.
4. Return the count with its full citation, explicit gaps and proposed next
   evidence. Ask before exporting or saving a handoff.
