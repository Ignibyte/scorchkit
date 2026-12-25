# ScorchKit

ScorchKit is a Rust application security engine. A project keeps the
release, deployment, evidence and open questions together across reviews.
You can follow a decision back to the check that produced it, see what
a reviewer concluded and pick up the investigation after a restart.

**[Start a Blue Team review](#start-a-blue-team-review)** · [Published installer](#start-a-project-in-omp) ·
[Try a saved review](#try-a-review) · [Meet the agents](#review-agents) ·
[Build the CLI](#install) · [Roadmap](docs/planning/ROADMAP.md)

## Start a Blue Team review

Keep one default project installation per user profile. The operator
CLI can also read saved evidence independently.

| Setup | What you can do | Where to start |
|---|---|---|
| **Local 1.3.19 candidate** | Run a managed review in a Docker project with the headless Kali worker, Rust service, PostgreSQL and report compiler. Requires a native Linux ARM64 Docker engine. | [Verify and install the offline archive](integrations/project/README.md). This candidate is unpublished. |
| **Published 1.2.0 release** | Start an inventory project in OMP on Linux ARM64 or AMD64 containers. | [Use the published installer](#start-a-project-in-omp). |
| **Operator CLI** | Replay saved evidence or list the approvals required for a private pilot. | [Build the CLI](#install) and [check pilot readiness](docs/guide/pilot-readiness.md). |

### What runs where in the local 1.3.19 candidate

```text
Operator or client
       │
       ▼
scorchkit-project ── request and result ──► Project runtime ◄──► PostgreSQL
       │                                     decides and records
       ├── approved inventory ──► Kali worker ──► result to launcher
       └── custom report build ─► Rust builder ─► WebAssembly to launcher
```

Only `scorchkit-runtime` and PostgreSQL stay up. For inventory work,
the host launcher starts a disposable `scorchkit-worker` on Kali.
The runtime decides whether the measurement counts as evidence. The full `scorchkit` operator CLI
is a separate installation. See [components, data flow and recovery](docs/architecture/project-runtime.md).

### Try the local candidate without a model

For an existing project, read [upgrade and rollback](integrations/project/README.md#upgrade-and-rollback)
first. Keep the original volume and private project identity. An inventory
backup alone cannot restore assignments.

For a fresh example, confirm that `scorchkit-project --version` prints
`scorchkit-project 1.3.19`. Start in a directory where `review-demo` does
not exist. No source checkout, host Rust compiler or model account is
required. Stop if any command fails.

```sh
scorchkit-project create review-demo --host cli &&
cd review-demo &&
scorchkit-project doctor &&
scorchkit-project managed example
```

In [the doctor report](integrations/project/README.md#read-the-component-report),
look for two healthy services and two verified job images. The launcher
version identifies your kit. No operation has been granted by these checks.

The last command previews a fictional release. Inspect it before accepting.
To proceed, run `read -r APPROVAL` in the same shell and paste just the
five-minute `approval` value without quotes. Keep it and the files in
`.local/` private.

```sh
scorchkit-project managed example --approval "$APPROVAL" &&
unset APPROVAL &&
scorchkit-project managed brief --authority .local/manager.json
```

The brief starts with four open questions. You have one inventory attempt
within an hour. Choose **one** of the following paths to grant
`inventory_scan` for the bundled example and submit its receipt.

<details>
<summary>Use the local CLI without a model</summary>

Run this once from `review-demo` in Bash or Zsh with `jq` and OpenSSL.
The command uses the current review head, runs the approved check and
submits only the receipt ID and citation for the inventory question.

```sh
(
  set -euC
  set -o pipefail
  umask 077
  manager=.local/manager.json
  parent=$(scorchkit-project managed brief --authority "$manager" | jq -er '.brief.head')
  step=$(openssl rand -hex 16)
  scorchkit-project managed step --authority "$manager" --parent "$parent" \
    --request-id "$step" --question inventory --allow inventory_scan \
    --format cyclone_dx --input modules/custom/example-report/fixtures/inventory.json \
    > .local/inventory-check.json
  jq -e --arg step "$step" '
    select(.receipt.attempt.request == $step and .result.citation != null)
    | {kind:"submit", question:"inventory", worker:$step, citation:.result.citation}
  ' .local/inventory-check.json > .local/inventory-reply.json
  scorchkit-project managed act .local/inventory-reply.json \
    --authority "$manager" --request-id "$(openssl rand -hex 16)"
  scorchkit-project managed brief --authority "$manager"
)
```

</details>

**Use Codex.** Continue in this project at the `managed config` step of
the [manager walkthrough](integrations/project/README.md#open-the-manager-in-codex).
Inspect the registration and confirm the provider may receive the project
data before starting a session. Ask the manager to submit the receipt.

> Run the approved inventory check once, submit its receipt, cite the result
> and tell me what still needs evidence.

The bundled inventory has two packages. After the receipt is submitted,
tenant isolation, session behavior and audit coverage still need proof.
To resume the same review within its lifetime, run these commands from
the project directory.

```sh
scorchkit-project down &&
scorchkit-project up &&
scorchkit-project managed brief --authority .local/manager.json
```

### What has been verified

The [1.3.19 component checks](docs/planning/COMPONENT-ACCEPTANCE.md)
cover image identities, service readiness, original storage, retained
receipts and [upgrading one project](docs/planning/COMPONENT-ACCEPTANCE.md#upgrade-one-existing-project)
with a staged launcher. All 23 programs passed on native ARM64. The current candidate is unpublished.

The [1.3.16 acceptance matrix](docs/planning/BLUE-ACCEPTANCE.md) maps the 19 Blue
Team tickets to 91 requirements and records the remaining limits. Local
testing exercised Codex tool calls without a model turn, OMP tool calls
with a scripted local responder, and Claude Code connections. Native Claude
tool calls, live Daybreak Blue and native AMD64 for 1.3.16 remain unverified.
A private product review requires [separate owner approval](docs/guide/pilot-readiness.md).

See the [defensive test plan](docs/guide/defensive-review.md),
[review workflow](#how-a-review-works), [read-only tmux view](docs/guide/tmux-status.md)
and [observed answers](docs/guide/reader-comparison.md).

## Run a local defense review

[ScorchKit Defense](integrations/defense/README.md) is the standalone
developer setup for checking inventories, finding missing package metadata
and verifying saved reports. It uses a headless Kali container without
network access or host mounts. Use the terminal or the project’s Codex MCP
tools. The 1.3.19 project kit already includes the worker.

## Start a project in OMP

The published installer follows the signed release channel, currently
**1.2.0**. Check the
[distribution prerequisites](integrations/project/distribution/START.md)
for Docker Compose, native OMP, tmux, Git, npx and the system tools.
From your projects directory on macOS or Linux, run this once.

```sh
npx --yes --allow-git=root github:Ignibyte/scorchkit-distribution my-project
```

It creates the folder, starts the service and database, checks their
health and opens OMP in the project. The report compiler downloads on
first use. Review which project data your chosen provider may receive
before starting a conversation.

Choose an OMP model with tool calling for delegation. The
[setup skill](integrations/project/template/.agents/skills/scorchkit-model-setup/SKILL.md)
covers provider choice and includes an optional Blackfrost example.
You can switch models with `/model`. No provider account ships with ScorchKit.

Ask “What is this project and where did we leave off?” OMP reads this
folder's instructions, review skills, roles and cached observation. To
try a supplied example, follow the [published inventory walkthrough](integrations/project/distribution/START.md#return-and-extend).
Return to the folder and type `omp` whenever the services are running.
`scorchkit-project down` stops them while retaining observations.

The kit includes a prebuilt Rust inventory service and an independent
compiler for [custom text reports](integrations/project/template/docs/module-development.md).
It needs no core checkout or host Rust toolchain. The project supports
local evidence review. For details on the full engine see [Install](#install).

## Choose a review on Apple silicon

| Task | Where to start | What it needs |
|---|---|---|
| Check a lockfile and compare a build record | [Release inventory](docs/guide/omp-inventory.md) · `omp-inventory --status` | The installed checkout and a running `scorchkit` Lima guest with its inventory database |
| Reopen a saved report | [Saved reader](#open-a-saved-review-in-omp) · `scorchkit-reader status` | The signed reader and an enrolled folder |
| Practice a refusal, restart and close | [Synthetic panel](docs/guide/omp.md#rehearse-a-refusal-and-restart) | A private rehearsal installation with bundled examples |

All three checks work without a model account. If the VM is unavailable,
you can still [compare installed inventory files](docs/guide/omp-inventory.md#roll-back-or-update)
and [locate saved records](docs/guide/local-files.md#what-to-keep).

## Open a saved review in OMP

The [private reader](docs/guide/reader-install.md) includes six role files
and a fictional sample. If the prepared Mac also has native OMP, use
`scorchkit-reader sample`, `scorchkit-reader enroll LABEL` and
`scorchkit-reader` in the enrolled folder. A standalone reader installation
uses the command names in its own guide.

The [saved-review application](docs/guide/reader.md)
answers questions locally about the selected report. Ask “What is still
open?” and then “Show source”. For a fictional record, `preview manager`
or `preview panel` shows the exact data and audience for an optional
[DeepSeek reading](docs/guide/reader.md#ask-a-live-reader). Sending requires
a second decision. Type `readings` to reopen replies, see which roles
stopped and check reported usage without sending more requests.

You can also [try the CLI](#try-a-review) on any supported platform.
The [local review beta](docs/planning/LOCAL-BETA.md) works with saved records
and requires no model provider. Running [application checks](#application-checks-and-authorization)
requires a separate engagement policy.

## Try a review

With Rust installed through `rustup`, run this from the repository root in
a POSIX shell. Cargo uses the [pinned toolchain](rust-toolchain.toml) and may
download dependencies on the first build. The review itself runs offline.
It needs no account, database, external scanner or agent session.

```sh
cargo run --locked --quiet -- review-controls --fixture < tests/fixtures/controls/panel.json
```

The [sample request](tests/fixtures/controls/panel.json) asks four questions
about a fictional checkout release. Each question is a **control** with
specific evidence requirements. Find `handoff` in the JSON report.

| Field | Initial value | What it tells you |
|---|---|---|
| `assigned` | `4` | Each applicable control has an assignment ID in `panel.assignments`. |
| `returned` | `0` | The host has yet to collect any opinions. |
| `closing` | `blocked` | The closing reviewer needs every specialist reply first. |
| `verified_controls` | `0` | No signed checks have established a pass. |

Here `workflow.next` is `collect_specialist_replies`. The CLI describes the
next action. Only the host can open reviewer sessions.

<details>
<summary>Replay one synthetic reply with jq</summary>

This example takes the SESSION assignment ID from the report and adds an
illustrative reply to a copy of the original request. It leaves the fixture
untouched. The author value is a test placeholder.

```sh
input=tests/fixtures/controls/panel.json
assignment=$(cargo run --locked --quiet -- review-controls --fixture < "$input" |
  jq -er '.panel.assignments.SESSION.id')
jq --arg id "$assignment" '
  .panel.replies = [{
    assignment: $id,
    control: "SESSION",
    author_sha256: ("1" * 64),
    opinion: "needs_context",
    rationale: "The record ends at sign-out. The next access decision is missing."
  }]' "$input" |
  cargo run --locked --quiet -- review-controls --fixture |
  jq '{handoff, coverage}'
```

Now `returned` is `1`. Three assignments remain outstanding, closing is
still blocked and all four controls remain `unexamined`. An opinion changes
the record of who answered. The evidence needed to verify a control is the same.

</details>

## Check a defensive review

On macOS or Linux, run `just review-check` from the repository root.
The [end-to-end test plan](docs/guide/defensive-review.md) covers saved
Daybreak examples, skill inventory, Stop callbacks and repair history.
No live model or target is required.

In the partial review, three specialists return opinions. SESSION stays
`policy_denied` after restart, closing stays blocked and **zero controls
are verified**. A passing test means ScorchKit preserved the gap.

For a saved review, [check the product and revision](docs/guide/private-baseline.md)
before interpreting the counts. An empty export can leave
[all four controls unanswered](docs/guide/private-baseline.md#when-the-saved-review-is-empty).

### Compare two readings in tmux

[Preview a saved summary](docs/guide/review-status.md), then
[open Manager and Reader in tmux](docs/guide/tmux-status.md). Both windows
show the same approved facts. Detaching clears them. Confirm permission
again to see the same review. The viewer works with both models offline.

For conversation, use **DeepSeek in OMP**. The operator can request a
second reading of the same approved summary in a separate Codex session
with Daybreak Blue enabled. The tmux windows display the results. They
do not connect the clients or send them commands.

On two fictional examples, both clients agreed with ScorchKit about
the open case count, verified controls and lack of release approval.
[Replay the four observed answers](docs/guide/reader-comparison.md#replay-without-contacting-a-model)
without another model request. The [13 acceptance cases](docs/planning/REVIEW-ACCEPTANCE.md#acceptance-cases)
also cover disagreement, denial, withdrawal and recovery. The separate
[PHP product review](docs/planning/ROADMAP.md#after-the-foundation) remains open.

## Review agents

### Managed projects in 1.3.19

The [eight project roles](integrations/project/template/.agents/roles/README.md#managed-review-roles-in-any-supported-host)
share a project history. The host coordinates conversations. The Rust
service checks each assignment, including child permissions, remaining
attempts and evidence required to close the review.

| Role | Responsibility |
|---|---|
| MANAGER | Assign eligible work, reconcile citations and surface the next unanswered question. |
| BUILD | Check [build identity](integrations/project/README.md#explain-build-evidence), software inventories, provenance and license declarations. |
| EVIDENCE | Reconcile [saved summaries](integrations/project/README.md#reconcile-saved-summaries) and report unknowns alongside counts. |
| CONFIG | Compare [saved deployment settings](integrations/project/README.md#compare-saved-configuration) with policy and review public certificate dates. |
| TENANT, SESSION, AUDIT | Review [signed control results](integrations/project/README.md#evaluate-saved-control-results) for access boundaries, sign-out and attributable events, respectively. |
| CLOSE | Independently review the exact snapshot, disagreements and gaps before attesting to closure. |

See [specialist coordination](integrations/project/README.md#coordinate-independent-specialists)
and [correction verification](integrations/project/README.md#verify-an-existing-correction)
for the full sequence. A later contradiction can reopen a corrected part.

### Saved control reviews

A full saved control round has **one manager, four specialists and a
separate closing reviewer**. A skill gives a host session its instructions.
The manager uses only the specialists applicable to the approved plan.

In [OMP](docs/guide/omp.md), enter `/scorch doctor` and then
`/scorch review sample 8 refusal` to try the bundled records.

For another host with access to an approved saved request and plan,
use the manager skill directly.

> Use `$scorchkit-manage-review` to review the saved request against the
> approved plan. Show me the outstanding roles, verified controls and
> next action. Stop before sharing any observation I haven't approved.

| Role and skill | What the role receives | What it returns |
|---|---|---|
| **Manager**<br>[`scorchkit-manage-review`](.agents/skills/scorchkit-manage-review/SKILL.md) | Approved plan, assignment details and permitted redacted observations | Checks assignments, collects replies and reports pending work, disagreements and the next action. |
| **Tenancy** · `TENANT`<br>[`scorchkit-review-tenancy`](.agents/skills/scorchkit-review-tenancy/SKILL.md) | Comparable allowed and denied operations across organizations | Explains which boundary the records demonstrate and whether a denied change left state intact. |
| **Session** · `SESSION`<br>[`scorchkit-review-session`](.agents/skills/scorchkit-review-session/SKILL.md) | Access before sign-out, the sign-out record and subsequent activity in the same client context | Identifies what happened to protected access and which client observations are missing. |
| **Audit** · `AUDIT`<br>[`scorchkit-review-audit`](.agents/skills/scorchkit-review-audit/SKILL.md) | Expected actions and sanitized event records | Evaluates completeness, attribution and redaction separately. |
| **Build** · `BUILD`<br>[`scorchkit-review-build`](.agents/skills/scorchkit-review-build/SKILL.md) | Source revision, release and inventory digests, build statement and issuer information | Explains whether the inventory belongs to the exact release under review. |
| **Closing reviewer**<br>[`scorchkit-review-close`](.agents/skills/scorchkit-review-close/SKILL.md) | Sanitized opinions, formal decisions, coverage and disputes | Summarizes supported claims, contrary evidence and missing proof. The manager retains responsibility for the next step. |

The host keeps the private roster, raw records and trusted issuer keys
outside the model. It gives each reviewer a separate session and enforces
the [limits on tools, file access and delegation](docs/guide/specialist-review.md).
Each specialist returns the assignment ID, control, a short rationale and
one opinion (`supports`, `disputes` or `needs_context`). The closing reviewer
must be distinct from every current and former specialist in the round.

## How a review works

The diagram shows the general reader contract. The OMP panel implements
the synthetic round. Private inputs, trusted Stop callbacks and signed
retests belong to separate workflows.

```mermaid
sequenceDiagram
    participant M as Manager and host
    participant K as ScorchKit CLI
    participant S as Specialists
    participant C as Closing reviewer
    M->>K: Submit plan, saved records and briefs
    K-->>M: Return coverage and assignment IDs
    loop Each applicable control
        M->>S: Send one approved observation and assignment
        S-->>M: Return opinion and rationale
        M->>K: Replay request with accumulated replies
        K-->>M: Return updated handoff
    end
    opt All specialists have replied
        M->>C: Send closing ID, sanitized opinions and decisions
        C-->>M: Summarize disagreements and gaps
        M->>K: Replay with closing response
        K-->>M: Return decision, next action and snapshot
    end
```

1. **Agree on the question.** The operator confirms the project, engagement,
   full revision, policy, applicable controls and any exclusions. The manager
   runs [`review-controls`](docs/guide/control-reviews.md) and retains the
   accepted `plan_id` separately. For real records, omit `--fixture`, set
   `fixture` to false and use `--expect-plan` with the approved ID and the
   same issuer settings on every panel call.
2. **Account for the inputs.** Preserve the original bytes privately. Check
   source counts and revisions before interpreting results. The optional
   [saved findings reader](docs/guide/saved-findings.md) takes a minimal set
   of fields from every page of the saved findings for that revision.
   A missing page blocks import. An empty export leaves assessment coverage unknown.
3. **Establish the formal result.** ScorchKit checks supplied cases against
   the plan, evidence and independently trusted issuer key. A signed failure
   is still a failure. Two opinions about the same artifact count as two
   opinions and one source. See [how evidence is counted](docs/architecture/review-evidence.md).
4. **Open the round.** The manager supplies a new round ID and one brief per
   applicable control. The CLI binds each assignment to the review snapshot,
   briefs and skill version. The host checks the skill and observation hashes
   before sharing anything. If redaction changes the bytes, register the
   excerpt separately. Stop if the requested model or approved skill is unavailable.
5. **Collect and replay.** The host checks the assignment and records a
   distinct author pseudonym. Append replies to a copy of the **request**,
   then run the reader again. Keep the generated report separately. The
   [handoff](docs/guide/specialist-review.md#resume-an-interrupted-round)
   lists outstanding roles and any interruptions, failures or budget limits.
6. **Reconcile disagreements.** Once every specialist has replied, the CLI
   issues a closing assignment. The closing reviewer compares the opinions
   with formal decisions. A disputed interpretation can go to a
   [replacement reviewer](docs/guide/specialist-review.md#reassign-a-reviewed-role).
   Keep the earlier reply and reason, use the new assignment ID and repeat
   closing. Changed evidence requires a fresh round.
7. **Save and resume.** Read `workflow.decision` and `workflow.next` alongside
   `handoff`. A failed check can take priority over missing replies. Retain
   the request and private JSON or HTML report. An explicit terminal notice
   or [trusted Stop hook](docs/guide/control-reviews.md#connect-host-stop-events)
   records the ending. A child session ending cannot close the manager's session.
   Replay the same input with the same trust settings to check the checkpoint
   and snapshot. To continue interrupted work in a new authorized session,
   preserve the original and remove the terminal notice from a copy.
8. **Verify the change.** Keep the original report. Link the fix revision
   and each claimed repair to [independent retest receipts](docs/guide/control-reviews.md#verify-part-of-a-repair).
   A later contradictory result can reopen one part while preserving the
   confirmed parts and the earlier decisions.

### What a finished round looks like

In the [OMP rehearsal](docs/guide/omp-rehearsal.md), four specialists
and a closer replied. The report showed **zero verified controls** and
two open cases because independent proof was missing.

In the separate [foundation rehearsal](docs/guide/foundation-rehearsal.md), all four
specialists and the closing reviewer replied. Only **TENANT** passed.
**SESSION** had a signed failure. **AUDIT** and **BUILD** lacked accepted
checks. The manager ended with `ended_with_gaps` and two open cases.
After a two-part fix, a later retest reopened the server-side part while
the client-side part stayed confirmed. The example demonstrates replay
and leaves product verification open.

## Other skills and integrations

The [eight repository skills](.agents/skills) include the six saved control roles,
[offline saved review](.agents/skills/scorchkit-saved-review/SKILL.md)
for explicitly requested saved records, and the
[development pipeline](.agents/skills/scorchkit-pipeline/SKILL.md) for changes
to ScorchKit itself. Neither supporting skill supplies a panel opinion.

The [host package](docs/guide/review-host.md) includes six additional
workflows over the Model Context Protocol (MCP). These names describe tasks.
They do not start background agents.

| Plugin skill | Current purpose |
|---|---|
| `prepare-security-engagement` | Inspect project setup or record explicitly requested inventory changes. |
| `plan-security-engagement` | Summarize existing scope and available coverage. |
| `run-application-security-workflow` | Reconcile a saved application run with its ledger and evidence. |
| `run-security-engagement` | Read existing job progress or cancel a specific job on request. |
| `report-security-findings` | Explain recorded findings and cite their evidence. |
| `verify-security-remediation` | Compare saved retest evidence and identify unresolved questions. |

[General MCP](docs/architecture/mcp.md#tools) publishes 22 operations over
stdio or authenticated HTTP. Direct scan launches, scheduling and resumption
are retired. The separate [managed inventory session](docs/guide/managed-review.md)
publishes only `review_catalog` and `review_step`. It can count retained
Cargo, npm, CycloneDX or SPDX records and cite the input. A count alone
cannot establish release provenance.

### Why we use OMP

We built ScorchKit with help from **OpenAI Codex**. We also tried using
the Codex harness to run authorized white-hat tests. In our own testing,
the harness repeatedly blocked runs, even with Daybreak Blue. We couldn't
finish the work consistently. Today we use Codex for defensive analysis
of saved evidence, code changes and regression tests. The optional
[Stop callbacks](docs/guide/control-reviews.md#connect-host-stop-events)
record session state. They cannot start another turn or delegate work.

**Oh My Pi (OMP)** runs our offline review panel. If a reviewer declines,
OMP saves the other replies and shows which assignment is still open.
In the [recorded rehearsal](docs/guide/omp-rehearsal.md), we resumed just
that assignment and checked the result independently with Rust.

The [OMP extension](docs/guide/omp.md) uses synthetic records and simulated
responses. It cannot launch scans or connect to a live model. ScorchKit
still enforces the engagement policy for every target operation.

### Models and hosts

Built-in inference is off by default. The [host contract](docs/guide/review-host.md)
describes how other integrations can coordinate isolated sessions. Check
[host readiness](docs/guide/host-readiness.md) and
[sharing permissions](docs/guide/private-review-context.md) before sharing
any records outside the synthetic panel.

The optional [model analysis](docs/architecture/model-analysis.md) feature
has six tasks of its own. They cover planning, finding validation,
correlation, attack-path reasoning, remediation and verification. This
feature starts disabled. Each task uses one configured provider and model.
Its output is labeled interpretation and cannot change a finding's status.

## Install

ScorchKit supports Linux, macOS and Windows. Install `rustup` and build
the core CLI from source.

```sh
git clone https://github.com/Ignibyte/scorchkit.git
cd scorchkit
cargo build --locked --release
./target/release/scorchkit --help
```

Cargo writes the binary to `target/release` by default (`scorchkit.exe` on
Windows). Use its path or put it on your `PATH`. The default build includes
`review-controls` and `review-findings`. Add features with Cargo's `--features`
option as needed.

| Feature | Adds |
|---|---|
| `storage` | PostgreSQL-backed projects, schedules and durable jobs. |
| `mcp` | MCP server and host readiness checks. Includes storage support. |
| `control-api` | Authenticated loopback control service for clients such as the [local console](apps/scorchkit-console/README.md). Includes storage support. |
| `team` | [Team service](docs/architecture/team-service.md) with a separate database and encrypted object store per project cell. |
| `infra`, `cloud` | Optional compatibility families. |

The [release guide](docs/guide/releases.md) covers the qualified
`infra,cloud,mcp` build. Reserve `--all-features` for repository validation.
See [getting started](docs/guide/getting-started.md) for configuration and
the [tool checklist](docs/tools-checklist.md) for optional dependencies.

## Application checks and authorization

ScorchKit covers source, secrets, dependencies, artifacts, web applications
and APIs. Only test systems you own or have explicit permission to assess.
Before any scan, the engine requires an engagement covering the exact target,
capability and effect class. Registering a project, installing a tool or
approving an agent prompt grants no permission. Read the
[security policy](SECURITY.md) for enforcement and reporting.

After an authorized check, you can follow a finding through three records.

1. **Observation.** The [finding record](docs/architecture/application-security-evidence.md)
   identifies what the scanner reported, where it occurred and which
   redacted evidence supports it.
2. **Review history.** [Triage](docs/architecture/finding-triage.md) appends
   the actor, reason and evidence for each decision. Related observations
   keep their original identities when [correlated](docs/architecture/source-runtime-correlation.md).
3. **Report.** [Scan reports](docs/architecture/report.md) present findings
   in the terminal, JSON, HTML, PDF or SARIF. The offline control workflow
   above has its own [request format](docs/guide/control-reviews.md#policy-contract).

### Current capability census

| Family | Registered modules | Notes |
|---|---:|---|
| DAST and recon | 89 | 67 application modules by default; 22 explicit compatibility modules |
| SAST | 22 | 21 application modules by default; ScoutSuite is explicit cloud-account compatibility |
| Infrastructure | Up to 5 | Four modules plus optional CVE correlation |
| Cloud | 5 | External adapters only |
| Maximum | 122 | All production registries including optional CVE correlation |

The [catalog](docs/architecture/application-security-catalog.md) explains
default and compatibility selections. The [registry checks](tests/module_census.rs)
verify the counts. See also [supply-chain evidence](docs/architecture/application-supply-chain.md)
and [isolated extensions](docs/architecture/extensions.md).

## Development

Start with the [constitution](CONSTITUTION.md), [agent instructions](AGENTS.md),
[security policy](SECURITY.md) and [roadmap](docs/planning/ROADMAP.md).
The [workspace guide](docs/architecture/workspace.md) maps the Rust packages.
Follow the [development guide](docs/guide/development.md#use-the-repository-pipeline)
from ticket creation through inspection and delivery. Run `just check` during
development and `just validate` before and after archival. Verify the final
receipt with `bash bin/pipeline.sh receipt` before committing.

## License

[MIT](LICENSE)
