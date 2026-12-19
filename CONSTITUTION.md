# ScorchKit Constitution

Binding rules for changing ScorchKit. The repository-owned pipeline and quality gate implement
these rules; agent-specific adapters may guide them but may not redefine them.

## §0 — Quality gates

Use `just check` for development and `just validate` for delivery. A successful delivery writes
a versioned receipt bound to the current worktree. The check recipe never writes a delivery receipt.

Static gates in every mode:

1. Rustfmt.
2. Clippy with warnings denied across every feature state derived by `bin/feature-states.sh`.
3. Workspace integration targets and console checks.
4. Rustdoc with warnings denied, including warnings Cargo prints without a failing exit status.
5. Cargo Audit.
6. Cargo Deny.
7. Cargo Machete.
8. Gitleaks.
9. ShellCheck plus workflow, hook, gate, and feature-state self-tests.
10. No unjustified lint suppression, blanket lint-group suppression, or ignored test without a
    nonempty reason.
11. Source bans: unsafe code, transmute, and library process exits.
12. No actionable TODO/FIXME/XXX markers outside planning documents.
13. Cargo Sort, Taplo, and typos.
14. Semgrep.

Delivery gates:

15. Integration-target line coverage at or above the baked floor.
17. Browser end-to-end checks for shipped interactive surfaces, using local fixtures and no remote
    target effects; fast mode retains a named skip.
18. Dogfood rendering of every shipped interactive result shape, including narrow and high-contrast
    states; fast mode retains a named skip.
19. Reviewed CSS digest drift and external-asset/source isolation for shipped interactive surfaces;
    fast mode retains a named skip.
21. PostgreSQL integration against a migrated database; missing `DATABASE_URL` is a failure.
22. CLI and MCP contract suites.
23. Offline repair replay and, on macOS arm64, a mandatory installed OMP rehearsal. This adds
    coverage for the host restart and child session boundaries that Rust replay alone cannot check.

Gate numbers are stable. New checks take the next number rather than renumbering existing checks.
Missing tools fail closed. Cargo commands run sequentially. Integration coverage retains its 62% floor.

## §3 — Ticket pipeline

The only normal delivery path is:

```text
intake (optional) → ticket/create → plan → design → implement → inspect
                  → validate → complete/archive → delivery gate → commit/PR
```

- Keep at most one spec/notes pair in `docs/planning/pipeline/active/`.
- Every active change has a canonical ticket under `docs/planning/tickets/open/`, an active spec and
  notes pair, and an open AAR.
- Ticket and spec requirements use EARS: one observable `shall` behavior and one verification method
  per row.
- Plan and design require explicit operator confirmation, expressed by invoking the phase transition.
- Implement follows the confirmed design. Inspect is a separate adversarial review checkpoint.
- Validate exercises the integration contract and requires a current delivery receipt.
- Complete updates durable docs, submits the AAR, archives the pair, and closes the ticket.
- Delivery reruns the same approved receipt-producing gate after completion because archival changes
  the worktree. DIFF is the normal mode.

`bin/pipeline.sh` owns deterministic creation, transitions, validation, and archival. Planning files
are the source of truth; no sidecar ticket system is required.

## §7 — Testing

For each behavior change, the implementing agent runs a functional scenario through its public interface.
Record the inputs, expected behavior, observed result, and command in the ticket notes.
Use integration and end-to-end checks for repeatable coverage. The owner retired unit and mutation testing on 2026-12-05. Do not add either kind of test. Tests must actually run. Database tests may
skip during an ordinary direct test command, but delivery gates 21 and CI must fail when the database
lane is unavailable. External-service or hardware gaps require a narrow reason in the pipeline notes.
Pre-existing failures are recorded and kept separate from the ticket unless the operator expands
scope.

## §14 — Code conventions

- Keep domain, policy, findings, evidence, and execution independent of CLI, MCP, storage, and agent
  providers.
- Deny unsafe Rust. Return typed errors on malformed or operator-controlled inputs.
- Document public items and modules. Justify every source suppression and ignored test locally.
- Preserve scanner evidence; agent analysis is a separate labeled layer.
- Comments explain why. Reuse existing seams before creating parallel ones.

## §15 — anti-circumvention

Evidence outranks prose. A claimed test or gate result is valid only when produced by the real
command. Do not weaken a gate, delete a test, lower a floor, or broaden an exclusion to finish a
ticket. The Git pre-commit hook checks a versioned content receipt from a real green delivery gate.
The receipt records the delivery mode. Staging does not change the receipt, but any content edit does.

## §18 — inspect and knowledge recall

Before plan and implementation, search the local knowledge register, comparable completed pipeline
notes, and relevant architecture documents. After implementation, perform independent correctness,
security, data-integrity, and simplification review where the change warrants them. Record findings
and dispositions in the inspect ledger. New reusable lessons go in both the AAR and the knowledge
register.

## §19 — local knowledge

ScorchKit owns its workflow knowledge in this repository:

| Surface | Location |
|---|---|
| Tickets | `docs/planning/tickets/` |
| Pipeline narratives | `docs/planning/pipeline/{active,queued,completed}/` |
| Knowledge register | `docs/planning/knowledge/INDEX.md` |
| AARs | `docs/planning/knowledge/aar/` |
| Architecture decisions | `docs/architecture/` |
| Bulletins | `docs/planning/bulletins/INDEX.md` |

Amendments must state the affected section and rationale. Tightening is routine; loosening must be
explicit and may not be smuggled into an unrelated ticket.
