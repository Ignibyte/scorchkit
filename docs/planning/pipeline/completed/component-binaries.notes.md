---
title: Give the runtime and measurement worker distinct executable names — notes
pipeline_id: 8f7a3211-43e8-49b9-b46a-07bdaf95d52c
---

# Give the runtime and measurement worker distinct executable names — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. AAR-115 and PR-scorchkit-kit-preflight-001 informed the plan. A host command can share an image executable name without running the same code. Qualify both canonical binaries and retain prior commands as image-local links.
- The operator approved the component work and lab installation, delegated routine decisions and authorized shelving TICKET-114. Proceed with A02 in the single pipeline. Use fictional inputs only and leave existing projects outside the selected lab alone.

## Phase 2 — Design

- Design confirmed under the same delegation. Use fresh versioned artifacts and update packaging references. No new program execution capabilities, extra privilege, new storage service or provider use.
- Keep the crate package names and host CLIs stable. Rename only the packaged binaries and canonical health and request commands.
- Use relative links and one binary per final image. Keep prior entry points usable without adding an extra executable payload.
- Rebuild the native worker, record its immutable identity and cut a new local candidate. The service and launcher check the same image and platform.
- Update the two Cargo manifests, Dockerfiles, worker pin, runtime capability identity, compose.yaml, installer command, package version, public project tests and current guides.
- Check installed image metadata, link targets, both commands, fixture equality and pinned worker rejection. Exercise the isolated CLI, real worker and previous kit transition suites. Run the repository gates.

## Phase 3 — Implement

- Renamed both Rust binary targets and switched the two image entry points, Compose readiness, project request client and direct service integration tests to the canonical names. Preserved the old image commands as relative symlinks. The service reports the canonical worker.
- Built and pinned the native worker, assembled local 1.3.17 and verified all four manifest identities, versioned guides and archive checksum. Extended the isolated kit test to compare commands.
- No deviation from the planned host compatibility or isolation. The service package version and kit version remain independent.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness, integrity and policy | Stored receipts compared against only the new pin, reproduced via defense-history after a real transition. | High | Accept the exact previous image for authenticated historical reads only. Retain all format, origin and checksum checks. Refuse predecessor work on fresh begin and pending finish. |
| 2 | Integrity and correctness | Brief used the current pin for an earlier measurement. | High | Read the image from the validated receipt without changing the ledger proof format. |
| 3 | Integrity | The original reproduction guide would use changed tests. | Medium | Point historical runs at the matching source revision. Document the rollback boundary before new receipts. |
| 4 | Simplification and policy | Binary links and fixed commands retain one executable per image. | Info | Kept the isolated entry point comparisons. Independent recheck accepted the historical and mixed-state fixes. |

## Phase 4 — Validate

- Rebuilt the native ARM64 candidate and verified SHA-256 1fae1b1295bc05f78d8e593102b2871345a686dde11ffa77792617b3a15aeea2. Inspected all four manifest entries and compared the output bytes of the original and current worker for the bundled two-entry CycloneDX inventory. Counts and citation matched.
- Ran integrations/defense/test.py with the new ID, project tests kit.py and footprint.py with the 1.3.17 payload and the 1.2.0 executable, worker.py with the same payload and worker_upgrade.py with that payload and the 1.3.16 payload. Both names reached the same code. The real unprivileged worker retained network, mount, output and resource restrictions. Wrong pins were refused. Package inventory counted 80 packages.
- The initial candidate failed defense-history on original receipts. The corrected build passed twice, including checksummed records, managed attribution, historical and new pins across restart, interrupted old work and rollback before new measurements. Also exercised real 1.2.0 rollback, import and interrupted update recovery.
- just check passed before and after the correction. Use the full receipt gate for validation and repeat after archival.
- Local native checks only. Published installers and the live lab remain unchanged.

## Phase 5 — Complete

- The unmodified DIFF gate passed 21 checks without skips, including 64.36% workspace line coverage. The pipeline verified the receipt on the validation transition.
- Updated the change log, roadmap, intake and knowledge register. Verified UID 65534 entry points, identical fictional results, unchanged isolation, previous-version rollback and historical evidence after restart.
- Submitted AAR-116. Close with the repository pipeline and run the full gate again after archival. The local 1.3.17 kit remains unpublished.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | Upgrade could not replay prior results. | Image identity changed with an executable name. | Validate the original producer in history separately from current dispatch. | Exercise previous worker receipts, pending work and new results through upgrade. |
| 2 | Initial transition fixture expected a managed attempt in general history. | Managed receipts are intentionally private. | Compare private proof in the brief and two independently recorded operations via history. | Check both visibility boundaries. |
