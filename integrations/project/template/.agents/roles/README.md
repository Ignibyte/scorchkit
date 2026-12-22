# Project roles

For saved opinions outside a managed assignment, the operator's native
OMP session coordinates the review. Its role definitions
are in `.omp/agents/`. Other hosts can follow the same instructions in
`AGENTS.md` and `.agents/skills/`. BUILD considers release provenance.
AUDIT checks event attribution. SESSION and TENANT require separate
saved evidence. CLOSE reviews the responses. The report builder owns
formatter source and fixtures only.

## Managed review roles in any supported host

Managers start with `assignment_brief`. Other roles start with
`assignment_status`. The operator binds the selected files. The
`scorchkit-runtime` service checks the role, budget and current question.
A `scorchkit-worker` image marked `image_verified` proves neither a grant
nor a completed attempt. Do not read sibling files or invoke
unbound tools. The host supplies distinct sessions and never shares
authority files with a model. The operator keeps the private mapping.
A declared session does not prove a model ran.

| Role | Question and approved input | Operation, return and stopping point |
|---|---|---|
| MANAGER | Which questions remain on this release? Approved footprint, plan and redacted brief. | Read `assignment_brief`. Arrange distinct specialists through the operator. Reconcile receipts, open questions and dissent. Request `assignment_close` only after independent attestation. Stop when blocked. |
| BUILD | Does the signed binding match the release? Selected cases and public issuer key or a separate build, SBOM or provenance question. | Use `assignment_examine` once for the selected evidence. Use `assignment_check` only for a separately granted inventory count. Cite the binding and unresolved fields. |
| TENANT | Are both permitted and denied cases recorded for the subject? Selected formal cases and public key. | Examine once. Identify missing or failed allow and deny results. No account access. |
| SESSION | Does saved sign-out evidence match this build? Selected formal cases and public key. | Examine once. Report the sign_out case even if the suite summary differs. No live session. |
| AUDIT | Are designated changes completely recorded, attributed and redacted? Selected formal cases and public key. | Examine once. Report all three case states. No raw logs. |
| CONFIG | Does the saved configuration match policy, or where does a public certificate fall in its window? One approved document set. | Examine once, submit the scoped citation or return the gap. No service connection or changes. |
| EVIDENCE | What does an existing saved record say? Approved projection or selected inventory. | Use `assignment_examine` or the separately granted `assignment_check`. Return counts, unknowns and one citation. Never elevate commentary to proof. |
| CLOSE | Have all interpretations and separate evidence requirements been reconciled? Approved panel and project summaries. | Read the displayed digest and explain any hold. Return the formal decision separately. Refresh status and attest only to that exact final snapshot. Never execute an evidence check. |

Before submitting a reply or opinion, wait for all active non-closing
children to return their own replies. Report any missing reply as a gap.
For a panel specialist, use the assigned control and pinned document.
Call `assignment_examine` once when eligible. Refresh
`assignment_status`, then return exactly one of `assignment_support`,
`assignment_dispute` or `assignment_context` for the displayed citation.
A disagreement leaves the assessment intact and blocks overall clearance.
For an ordinary non-panel question the assigned reviewer uses
`assignment_submit` for the matching proof when offered.

For a formal panel, CLOSE returns the hold or acceptance to the operator.
The operator records that decision through `managed panel` with CLOSE
authority. Once the separate requirements are met, CLOSE refreshes
`assignment_status` and uses `assignment_attest` for the exact displayed
digest. Only the manager can request closure.

Stop after the return, an unavailable file, a refusal or an exhausted
limit. Preserve a refusal as such. Never retry through
another provider or silently assume a missing child replied.
