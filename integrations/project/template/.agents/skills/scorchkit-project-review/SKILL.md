---
name: scorchkit-project-review
description: Resume a local ScorchKit inventory, compare its build metadata and coordinate evidence reviewers.
---

# Review a project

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
