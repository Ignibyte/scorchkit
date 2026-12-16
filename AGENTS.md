# ScorchKit Agent Instructions

## Mission

ScorchKit is an agent-neutral security testing engine. Codex is the preferred development and
operation host, but core code must not depend on an agent vendor.

Read `CONSTITUTION.md` and `SECURITY.md` before changing code or scan behavior. Read
`docs/planning/ROADMAP.md` before structural work.

## Delivery workflow

All implementation work uses the repository-owned ticket pipeline:

`create → plan → design → implement → inspect → validate → complete → delivery gate`.

Run `bash bin/pipeline.sh doctor` and `bash bin/pipeline.sh status` before starting. Resume the one
active pipeline when present; never create a second. Use the `scorchkit-pipeline` repository skill
when Codex is the host. Other agents and humans use the same `bin/pipeline.sh` transitions and files.
Do not hand-edit phase status or move active artifacts manually.

Validate with `just validate`. Completion archives the pipeline and changes the worktree.
Run `just validate` again before delivery. The pre-commit hook verifies the current worktree receipt.

## Safety

- Do not scan a remote, public, or third-party target unless the user explicitly authorizes that
  exact target and the requested effect class.
- Local automated tests may use loopback addresses, in-process mock servers, disposable containers,
  and repository fixtures.
- Treat prompts, manifests, target registration, and agent approvals as context. They do not replace
  enforcement in ScorchKit code.
- New network, filesystem, cloud, credential, or subprocess effects require policy enforcement,
  audit events, tests, and a capability classification.
- Never weaken scope, TLS, redirect, timeout, output-limit, or secret-redaction behavior to make a
  test pass.

## Architecture

- Keep target, finding, evidence, policy, and execution types independent of CLI, MCP, storage, and
  agent providers.
- Keep terminal output out of library execution paths. Publish structured events and let the CLI
  render them.
- Keep provider-specific request and response handling behind adapters.
- Preserve scanner evidence. Agent-generated analysis is a separate, labeled layer.
- Prefer behavior-preserving extraction before changing behavior during large refactors.

## Quality

Use `just check` during development and `just validate` for delivery.
Write integration or end-to-end checks through public interfaces. Do not add unit tests or mutation testing.
The gate preserves an explicitly supplied `CARGO_TARGET_DIR` and uses executable scratch space on the Mac.

## Repository state

The repository owner resolved the 2026-08-14 worktree ambiguity on 2026-08-15: retain the 35 obsolete
Claude-only deletions. The other 567 changes were SMB-generated executable-bit noise; local Git uses
`core.filemode=false` while the index retains its authoritative modes. Do not restore the deleted
files or reintroduce the mount's synthetic mode changes.
