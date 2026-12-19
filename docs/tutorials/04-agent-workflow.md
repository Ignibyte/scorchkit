# 04 — Agent workflow

## Try the OMP panel

After [installing OMP and the extension](../guide/omp.md), enter these
commands in the review session. Use a fresh round name.

```text
/scorch doctor
/scorch review tutorial 8 refusal
/scorch status tutorial
/scorch resume tutorial
/scorch close tutorial
/scorch report tutorial
```

The first status shows three replies and one unanswered assignment.
After resume and close, all four specialists have replied. The report
still shows zero verified controls. See the [rehearsal results](../guide/omp-rehearsal.md).

## Separate development workflow

The remaining examples require a development host with repository access.
The packaged OMP panel only accepts synthetic review commands. Read
`AGENTS.md` before making repository changes.

## 1. Open the repository

Open the ScorchKit repository in your development host. Ask for the current workflow state before requesting a
change:

```text
Read the repository instructions and show the active ScorchKit ticket and pipeline phase.
```

The expected source of truth is the repository, not the conversation:

- `CONSTITUTION.md` defines binding quality and delivery rules;
- `AGENTS.md` defines host-neutral working rules;
- `SECURITY.md` defines effect authorization;
- `docs/planning/ROADMAP.md` orders baseline and technical-debt work;
- `bin/pipeline.sh` owns ticket transitions;
- `bin/gate.sh` owns the delivery verdict.

## 2. Request a repository change

Give the outcome and constraints, not a vendor-specific slash command:

```text
Add a source scanner for <behavior>. Use the ScorchKit pipeline, write observable requirements,
preserve the engagement boundary, add regression tests, and stop before commit or push.
```

The host should resume the one active ticket or create one through the pipeline script. Plan and design
confirmation, inspect findings, validation commands, and the AAR remain in versioned files. Other
agents and humans can continue the same work without reconstructing a chat transcript.

## 3. Ask for an authorized scan

State the ownership or permission boundary, exact target, and allowed effect class. A useful request
looks like:

```text
I own the loopback service at http://127.0.0.1:8080. Review the generated engagement and run only
the quick profile. Do not broaden scope or contact another address.
```

The statement gives the host context. It does not bypass ScorchKit. The CLI or library must still load
an engagement that authorizes the canonical target, capability, and effect. Redirects, DNS answers,
derived native targets, subprocesses, code paths, credentials, and cloud resources remain subject to
their code-level checks.

## 4. Separate evidence from analysis

Ask the agent to retain the raw report and label any interpretation:

```text
Review reports/current.json. Keep scanner evidence unchanged. Separate confirmed observations,
inferences, likely false positives, and remediation suggestions.
```

ScorchKit's optional AI layer follows the same rule. Built-in inference defaults to disabled. A host cannot grant effects or rewrite
scanner evidence.

## 5. Finish through the delivery receipt

For implementation work, ask the host to continue through the repository gates:

```text
Continue the active ticket through inspection and validation. Run the canonical diff gate, update
durable documentation and the AAR, archive through the pipeline script, then rerun the diff gate and
show the matching receipt. Do not commit or push.
```

The required path is:

```text
create → plan → design → implement → inspect → validate → complete → delivery
```

A green message is not delivery evidence. The exact worktree must match the receipt written by a
real DIFF or FULL gate.

## 6. Use another agent

An agent that does not load repository skills can still follow `AGENTS.md` and run the same scripts. Do
not recreate `.claude/commands`, Forge state, or another agent-owned ticket store. Agent-specific
adapters may improve ergonomics, but ScorchKit remains the effect and evidence authority.

## Troubleshooting

| Symptom | Check |
|---|---|
| Agent proposes work without a ticket | Ask it to read `AGENTS.md` and run `bash bin/pipeline.sh status`. |
| Agent treats a prompt as scan permission | Stop the run and create or correct the ScorchKit engagement. |
| Agent claims green without a receipt | Run `bash bin/pipeline.sh receipt`; stale or missing means delivery is unproven. |
| Guidance looks stale | Start a new host session from the repository root so `AGENTS.md` discovery runs again. |
