# ScorchKit knowledge register

Search this file before plan and implementation, then read the linked AAR, completed pipeline notes,
or architecture document. Capture reusable knowledge here and in the current AAR.

## ID conventions

- `PR-scorchkit-<slug>-NNN`: prevention rule.
- `BF-scorchkit-<slug>-NNN`: bug or failure pattern.
- `AD-scorchkit-<slug>-NNN`: architecture decision.

## Standing rules

| ID | Rule | Source |
|---|---|---|
| `BF-scorchkit-review-cache-credit-001` | A terminal roster alone could credit an unmatched role. | [AAR-129](aar/AAR-129-review-observability.md) |
| `PR-scorchkit-review-cache-credit-001` | Pin eligible prior replies at open and check new tool results against child assignments and completions. | [AAR-129](aar/AAR-129-review-observability.md) |
| `BF-scorchkit-review-publication-001` | Moving publication after sealing initially lost the unavailable specialist JSON. | [AAR-129](aar/AAR-129-review-observability.md) |
| `PR-scorchkit-review-publication-001` | Seal before scripted output and check both successful and unsuccessful stream contracts. | [AAR-129](aar/AAR-129-review-observability.md) |
| `PR-scorchkit-session-single-shot-accountability-001` | Keep the red `web_request` worker a single-shot, per-request-ledgered probe; sessions/multi-step flows come from the operator carrying the token in a `Cookie`/`Authorization` header (framing headers stay reserved), not from a cookie-jar/redirect tool that would bundle actions behind one ledger entry (ground rule 4). | [AAR-124](aar/AAR-124-session-capability-proof.md) |
| `PR-scorchkit-operator-tool-confinement-001` | Confine an OMP operator with `--tools ''` + `--only-mcp <server>` + an **absolute-path** deny-by-default `tool_call` hook whose allowlist is engine-derived, and refuse to launch unless a hook load-sentinel proves the hook loaded. `--tools` (run flag, not settings/`render-system`) is the real built-in disable; a bad `--hook` path fails open, so loading must be proven before any model runs. | [AAR-120](aar/AAR-120-operator-confinement.md) |
| `PR-scorchkit-record-matches-code-001` | A pipeline record (plan/design/inspect/validate) must describe the code that actually ships; reconcile every phase doc against the full worktree diff before `pass inspect`/`pass validate`, or an inspect against a stale design can assert false invariants and launder un-reviewed capability. | [AAR-114](aar/AAR-114-red-roles.md) |
| `BF-scorchkit-operator-preflight-mcp-lock-001` | A hook-load pre-flight that runs `omp` in the project dir loads the project's `.mcp.json` and starts a second MCP server that contends with the real run for the project lock; run such pre-flights in an empty scratch dir and pass the hook by absolute path. | [AAR-120](aar/AAR-120-operator-confinement.md) |
| `BF-scorchkit-macos-delivery-env-001` | A delivery-gate receipt on a macOS dev host needs a canonical `TMPDIR` (the `/tmp` and `/var` symlinks fail canonicalization checks), `SCORCHKIT_BROWSER` at the `Google Chrome.app` binary, `OMP_BIN` at the real binary (not the `~/.local/bin` symlink), and `pg_dump`/`pg_restore` on PATH. | [AAR-114](aar/AAR-114-red-roles.md) |
| `BF-scorchkit-lab-amd64-emulation-001` | **RESOLVED 2026-12-24.** The rootless Lima lab daemon registered no qemu `binfmt_misc` handler, so amd64-only images exited with `exec format error`. The dead end was `tonistiigi/binfmt --install` from a rootless **container** — its registration never leaves that ephemeral container's namespace. Fix (done): install qemu binfmt at the **VM level** then restart the rootless daemon so its container namespace inherits the handlers. Steps on the Lima VM (`limactl shell ddev`, Ubuntu 26.04 = `resolute`): `sudo apt-get install -y qemu-user qemu-user-binfmt` (the old `qemu-user-static` is split into these two on 26.04), then `systemctl --user restart docker`. The restart is only needed when the daemon was already running before binfmt was registered; on a clean boot `systemd-binfmt` registers before the user docker service starts. Proven: `vulnerables/web-dvwa:1.9` (amd64) runs under emulation (`uname -m`→`x86_64`), contained (no host ports, `sk-range` `Internal=true`), served `HTTP 302`. amd64 rungs 4–6 are now runnable in this lab. | [AAR-127](aar/AAR-127-external-offensive-range.md) |
| `BF-scorchkit-red-grant-choices-001` | A host CLI `--allow choices` list that enumerates only packaged inventory ops rejects newly-added grant names. | [AAR-114](aar/AAR-114-red-roles.md) |
| `BF-scorchkit-component-acceptance-001` | The general installation path can activate globally when an installer-managed link is absent. | [AAR-119](aar/AAR-119-component-acceptance.md) |
| `BF-scorchkit-component-agent-guide-001` | A local inventory example could stop after measurement and leave the required receipt reply pending. | [AAR-118](aar/AAR-118-component-agent-guide.md) |
| `BF-scorchkit-component-doctor-001` | Checking only a parent mount could overstate the health of the original project database. | [AAR-117](aar/AAR-117-component-doctor.md) |
| `BF-scorchkit-component-binaries-001` | A new image pin blocked replay and risked attributing an earlier result to the current image. | [AAR-116](aar/AAR-116-component-binaries.md) |
| `BF-scorchkit-component-architecture-001` | A single example suggested the manager was the only possible submitter. | [AAR-115](aar/AAR-115-component-architecture.md) |
| `BF-scorchkit-source-export-001` | A required Rust module under a reports directory was absent from the default Git file list. | [AAR-113](aar/AAR-113-blue-handoff.md) |
| `BF-scorchkit-pilot-scope-receipts-001` | A complete subset and a global history head could obscure missing evidence and the selected case’s receipts. | [AAR-112](aar/AAR-112-blue-pilot.md) |
| `BF-scorchkit-fresh-host-catalog-001` | A cached tool list made a new connection appear ready for an undiscovered call. | [AAR-111](aar/AAR-111-blue-acceptance.md) |
| `BF-scorchkit-kit-preflight-001` | Late image checks and early file checks could respectively switch a launcher too soon or miss edits. | [AAR-110](aar/AAR-110-blue-kit.md) |
| `BF-scorchkit-explicit-status-baseline-001` | Two managed reviews of the same release inherited changes from a preceding deployment. | [AAR-109](aar/AAR-109-blue-status.md) |
| `BF-scorchkit-governing-retest-001` | A later pass obscured the governing failure reference on a reopened repair. | [AAR-108](aar/AAR-108-blue-recheck.md) |
| `BF-scorchkit-applicable-roster-001` | A mixed roster with an approved exclusion could not start. An observation with two applicable sources could not be returned. | [AAR-107](aar/AAR-107-blue-panel.md) |
| `BF-scorchkit-control-projection-001` | A rejected claim for an unrelated release could influence current case counts or hide the accepted inventory digest. | [AAR-106](aar/AAR-106-blue-controls.md) |
| `BF-scorchkit-certificate-clock-001` | A maximum-date public fixture could produce a next transition outside the permitted time domain. | [AAR-105](aar/AAR-105-blue-certificates.md) |
| `BF-scorchkit-configuration-selection-001` | The launcher could read and offer a configuration capture larger than the service permits. | [AAR-104](aar/AAR-104-blue-configuration.md) |
| `BF-scorchkit-report-attribution-001` | A later conflicting run left the first producer and scope attached to a mixed report. | [AAR-103](aar/AAR-103-blue-reports.md) |
| `BF-scorchkit-spdx-exception-001` | A standalone license exception could satisfy a package declaration requirement. | [AAR-102](aar/AAR-102-blue-provenance.md) |
| `BF-scorchkit-document-replay-001` | A retry acknowledged the measurement while the requested private SBOM could still be absent. | [AAR-101](aar/AAR-101-blue-sbom.md) |
| `BF-scorchkit-build-placeholder-001` | Equal version placeholders in two files could appear to resolve an exception. | [AAR-100](aar/AAR-100-blue-build.md) |
| `BF-scorchkit-manager-handoff-001` | An offline summary could direct work to an expired reviewer or a closer the manager had never assigned. | [AAR-099](aar/AAR-099-blue-manager.md) |
| `BF-scorchkit-managed-occurrence-001` | A managed inventory measurement originally reached unbound inventory history. | [AAR-098](aar/AAR-098-blue-enforcement.md) |
| `BF-scorchkit-review-stop-reason-001` | A fresh read after expiration could replace a prior no-work or exhausted-count stop with the later time limit. | [AAR-097](aar/AAR-097-blue-ledger.md) |
| `BF-scorchkit-worker-lifetime-001` | A fixed auxiliary command inherited client limits without inheriting the checker’s internal deadline. | [AAR-096](aar/AAR-096-blue-worker.md) |
| `BF-scorchkit-concurrent-discovery-001` | Exclusive discovery blocked concurrent client startup even though a sequential stdio test passed. | [AAR-095](aar/AAR-095-blue-capabilities.md) |
| `BF-scorchkit-footprint-origin-001` | A restored citation could be mistaken for a project-local measurement. | [AAR-094](aar/AAR-094-blue-footprint.md) |
| `PR-scorchkit-component-acceptance-001` | For a single-project transition verify the existing shared link before installing. Check staging, launcher identity, retained history and other projects after restart. | [AAR-119](aar/AAR-119-component-acceptance.md) |
| `PR-scorchkit-component-agent-guide-001` | Test the installed instructions from discovery through submission and restart. Verify role and client boundaries against the observed service response. | [AAR-118](aar/AAR-118-component-agent-guide.md) |
| `PR-scorchkit-component-doctor-001` | Check the service image, Docker health, complete expected mount set, original binding and live service reply before describing a ready project. | [AAR-117](aar/AAR-117-component-doctor.md) |
| `PR-scorchkit-component-binaries-001` | Enforce the current image at begin and finish. Check previously qualified producers only while reading stored receipts, and use the recorded image in the brief. | [AAR-116](aar/AAR-116-component-binaries.md) |
| `PR-scorchkit-component-architecture-001` | Trace one complete action and check the delegated path before naming the responsible role. | [AAR-115](aar/AAR-115-component-architecture.md) |
| `PR-scorchkit-source-export-001` | Check the proposed Git tree for omitted source modules and build the packaged runtime from a clean export before handoff. | [AAR-113](aar/AAR-113-blue-handoff.md) |
| `PR-scorchkit-pilot-scope-receipts-001` | Keep the scope of a workflow decision explicit. Preserve unknown case counts and cite signed receipts for each selected repair part. Recheck permission across input waits. | [AAR-112](aar/AAR-112-blue-pilot.md) |
| `PR-scorchkit-fresh-host-catalog-001` | Use independent cold profiles for native discovery probes and conversations. Confirm live tool results against protected service receipts and authorization events. | [AAR-111](aar/AAR-111-blue-acceptance.md) |
| `PR-scorchkit-kit-preflight-001` | Before activation check present tags. Recheck project storage and file hashes after offline image preparation. Use an atomic private journal bound to the project and target. | [AAR-110](aar/AAR-110-blue-kit.md) |
| `PR-scorchkit-explicit-status-baseline-001` | Preserve the exact prior review and release, even when release identities coincide. Compare missing evidence separately from equal citations. | [AAR-109](aar/AAR-109-blue-status.md) |
| `PR-scorchkit-governing-retest-001` | Keep a reference to the observation that governs each part independently from the most recent submission. | [AAR-108](aar/AAR-108-blue-recheck.md) |
| `PR-scorchkit-applicable-roster-001` | Use the formal reader for roster membership. Bind each source using the replayed input, exact role and observed citation. Exercise exclusions and multi-source records together. | [AAR-107](aar/AAR-107-blue-panel.md) |
| `PR-scorchkit-control-projection-001` | Project only the shared evaluator’s applicable claims into current counts and bindings. Report rejection reasons separately. Verify a matching claim alongside a rejected claim and separately exercise absent release links. | [AAR-106](aar/AAR-106-blue-controls.md) |
| `PR-scorchkit-certificate-clock-001` | Limit advertised future transitions to representable reference instants and test both endpoints through the installed client. | [AAR-105](aar/AAR-105-blue-certificates.md) |
| `PR-scorchkit-configuration-selection-001` | Use the profile input limit for both first selection and recheck. Verify the exact limit and one byte above it through the installed client. | [AAR-104](aar/AAR-104-blue-configuration.md) |
| `PR-scorchkit-report-attribution-001` | Publish attribution only after all runs agree. Test both producer orders and keep separate counts for unknown completion, omitted and unidentified records. | [AAR-103](aar/AAR-103-blue-reports.md) |
| `PR-scorchkit-spdx-exception-001` | Review the pinned list boundary. Keep exception IDs, missing and unknown declarations out of the recognized license count. Report unavailable document coverage even when a signed digest matches. | [AAR-102](aar/AAR-102-blue-provenance.md) |
| `PR-scorchkit-document-replay-001` | On an authenticated retry of an export, confirm authorization, regenerate from pinned bytes, verify the original output digest and recover the private copy exclusively. | [AAR-101](aar/AAR-101-blue-sbom.md) |
| `PR-scorchkit-build-placeholder-001` | Check the original reader’s field-presence rules before matching names or versions. Retain separate counts for absent versions, unexplained fingerprints and signed binding. | [AAR-100](aar/AAR-100-blue-build.md) |
| `PR-scorchkit-manager-handoff-001` | Resolve a live owner and an exact question for each suggested action. Compare the same summary before and after expiry, delegation and reconnection. | [AAR-099](aar/AAR-099-blue-manager.md) |
| `PR-scorchkit-managed-occurrence-001` | Keep managed measurements with their protected receipt. Test all unbound history routes after successful execution. | [AAR-098](aar/AAR-098-blue-enforcement.md) |
| `PR-scorchkit-review-stop-reason-001` | Preserve the prior terminal cause and expose expiration separately. Exercise a stopped review after the deadline and an in-flight step crossing it. | [AAR-097](aar/AAR-097-blue-ledger.md) |
| `PR-scorchkit-worker-lifetime-001` | Verify the deadline in each fixed execution path. Inspect a running worker and require cleanup by container ID even when input stalls. | [AAR-096](aar/AAR-096-blue-worker.md) |
| `PR-scorchkit-concurrent-discovery-001` | Run concurrent read-only discovery through a real host and a second client with reduced grants. Serialize checks against changes and revalidate all outcomes. | [AAR-095](aar/AAR-095-blue-capabilities.md) |
| `PR-scorchkit-footprint-origin-001` | Record local collection atomically by occurrence. Compare identical legacy, restored and freshly measured rows. | [AAR-094](aar/AAR-094-blue-footprint.md) |
| `BF-scorchkit-review-outcome-001` | The first MCP comparison error obscured whether a report changed or the checker failed. | [AAR-093](aar/AAR-093-defense-local.md) |
| `PR-scorchkit-review-outcome-001` | Exercise actual tool calls and distinguish invalid input, unavailable checks and mismatches. | [AAR-093](aar/AAR-093-defense-local.md) |
| `BF-scorchkit-channel-history-001` | Sorting installed releases confused the last staged version with the last version used by a project. | [AAR-092](aar/AAR-092-private-distribution.md) |
| `PR-scorchkit-channel-history-001` | Bind rollback to the actual project predecessor. Exercise skipped versions and an unrelated damaged cache. | [AAR-092](aar/AAR-092-private-distribution.md) |
| `BF-scorchkit-cold-start-001` | Pull progress mixed with JSON, npm 12 required explicit Git permission and the registry required separate visibility settings. | [AAR-092](aar/AAR-092-private-distribution.md) |
| `PR-scorchkit-cold-start-001` | Test the published command with an empty user profile and image store, parse its JSON, and verify both signed downloads and registry access independently. | [AAR-092](aar/AAR-092-private-distribution.md) |
| `BF-scorchkit-platform-001` | An emulated project could select the native platform when activating a staged kit. | [AAR-091](aar/AAR-091-portable-install.md) |
| `PR-scorchkit-platform-001` | Use Docker's server architecture, preserve the project platform and require explicit switching. Check actual prior releases. | [AAR-091](aar/AAR-091-portable-install.md) |
| `BF-scorchkit-kit-recovery-001` | A fresh archive did not repair a damaged installed copy. | [AAR-091](aar/AAR-091-portable-install.md) |
| `PR-scorchkit-kit-recovery-001` | Test both clean installs and installed corruption. Preserve conflicts and document recovery. | [AAR-091](aar/AAR-091-portable-install.md) |
| `BF-scorchkit-native-signin-001` | Model discovery succeeded before a native Keychain request timed out. | [AAR-090](aar/AAR-090-portable-omp.md) |
| `PR-scorchkit-native-signin-001` | Verify the model and completed reply in the actual session. Time the first prompt with the operator. | [AAR-090](aar/AAR-090-portable-omp.md) |
| `BF-scorchkit-console-workspace-001` | Missing dependency workspace members broke SQLx metadata during compilation. | [AAR-090](aar/AAR-090-portable-omp.md) |
| `PR-scorchkit-console-workspace-001` | Check the physical checkout, approved pin and offline workspace metadata before building the console. | [AAR-090](aar/AAR-090-portable-omp.md) |
| `BF-scorchkit-project-context-001` | An OMP project hook also ran in child sessions and repeated the manager summary there. | [AAR-089](aar/AAR-089-project-bootstrap.md) |
| `PR-scorchkit-project-context-001` | Check the actual manager and reviewer requests and unrelated folders in interactive OMP. | [AAR-089](aar/AAR-089-project-bootstrap.md) |
| `PR-scorchkit-project-state-001` | Verify an existing project's volume binding before starting services. | [AAR-089](aar/AAR-089-project-bootstrap.md) |
| `PR-scorchkit-coverage-files-001` | Preserve names present before coverage. Collect only recognized new regular profiles under Cargo's selected target, including on failure. Check ignored folders for retained records before cleaning. | `AAR-088-coverage-files` |
| `BF-scorchkit-coverage-files-001` | An isolated instrumented child can leave empty or populated default profiles in the checkout even though Git ignores them. | `AAR-088-coverage-files` |
| `BF-scorchkit-inventory-completion-001` | A finish on a second choice hid a cutoff and the next session reused the incomplete opinion. | [AAR-128](aar/AAR-128-inventory-reply-integrity.md) |
| `PR-scorchkit-inventory-completion-001` | Check one choice, consistent completion IDs and a single finish before accepting a streamed opinion. Verify recovery on a fresh invocation. | [AAR-128](aar/AAR-128-inventory-reply-integrity.md) |
| `PR-scorchkit-reader-attribution-001` | Keep the historical model list separate from the live pin. Reopen a mixed journal and check attempts and original attribution. | [AAR-128](aar/AAR-128-inventory-reply-integrity.md) |
| `BF-scorchkit-inventory-coverage-001` | A manager claimed completion with one or both specialists missing. | [AAR-128](aar/AAR-128-inventory-reply-integrity.md) |
| `PR-scorchkit-inventory-coverage-001` | Check assigned opinions against the case, role and selected model before accepting a release answer. | [AAR-128](aar/AAR-128-inventory-reply-integrity.md) |
| `PR-scorchkit-closing-budget-001` | Check the remaining launch allowance even when a formal close is pending. Exercise an exact fit, exhaustion and a resumed refusal. | [AAR-128](aar/AAR-128-inventory-reply-integrity.md) |
| `PR-scorchkit-inventory-session-001` | Inspect the actual outbound inventory tool set and require a complete terminal answer attributed to the requested session and model. A process exit or a tool request alone cannot prove a reading. | `AAR-087-omp-review-recovery` |
| `BF-scorchkit-inventory-source-001` | A live manager used the report digest where a source commit was required. | `AAR-087-omp-review-recovery` |
| `PR-scorchkit-inventory-source-001` | Name both source fields and verify each model comparison against the original commits. | `AAR-087-omp-review-recovery` |
| `PR-scorchkit-cli-diagnostic-stream-001` | Set the diagnostic writer once at the CLI entry point and test results with both default and explicit filters. Capture stdout and stderr independently without dumping private diagnostics. | `AAR-086-cli-diagnostic-stream` |
| `PR-scorchkit-release-source-identity-001` | Check the exact project identity against an independently confirmed repository, guide examples, host metadata and workflow references. Rehearse rejection of a different builder after recalculating checksums. | `AAR-085-release-source-identity` |
| `PR-scorchkit-webhook-json-output-001` | Test structured CLI output with tracing enabled. Parse the complete stdout document and verify diagnostics on stderr. | `AAR-084-webhook-json-output` |
| `PR-scorchkit-windows-catalog-location-001` | Recheck existing approvals against the complete authorized file location. Prove a same-name, same-content neighbor cannot conceal a revocation or change saved history. | `AAR-083-windows-catalog-location` |
| `PR-scorchkit-portable-approval-checks-001` | Exercise authorization through the original configuration after a canonical path round trip. Test the same signed bytes under a different parent and verify the complete prior history. | `AAR-082-portable-approval-checks` |
| `PR-scorchkit-windows-local-state-001` | Check a clean checkout against its Git blobs and require native execution of version output, portable record paths and authorized local publication. | `AAR-081-windows-local-state` |
| `PR-scorchkit-reader-json-001` | Check the declared finish reason, preserve any valid counters on failure and retest every new signed reader with real bounded fictional replies. | `AAR-080-reader-json` |
| `PR-scorchkit-cargo-target-list-001` | Avoid native line endings as data delimiters and require a distinct end marker before executing an integration target list. | `AAR-079-cargo-target-list` |
| `PR-scorchkit-windows-test-names-001` | Compare the exact target arguments against the workspace inventory under LF and CRLF and verify a failing child still fails the command. | `AAR-078-windows-test-names` |
| `PR-scorchkit-review-readers-001` | Reserve the attempt before sending, bind it to an exact source, guard the history separately and interrupt unresolved roles on recovery without replaying requests. | `AAR-077-review-readers` |
| `PR-scorchkit-runner-tools-001` | Check the exact release archive and executable before relying on a hosted tool, then cross-compile all integration targets with warnings denied. | `AAR-076-runner-tools` |
| `PR-scorchkit-reader-package-001` | Interrupt a copy, rehearse partial link and removal states, roll back twice, then reopen the actual sample. Restore only commands whose ownership is established. | `AAR-075-reader-package` |
| `PR-scorchkit-review-ci-001` | Verify backup client major versions at the job boundary and build a newer checker with an explicitly selected compiler independent of the product. | `AAR-074-review-ci` |
| `PR-scorchkit-review-application-001` | Exercise explicit source questions and cross-session switches through the installed host. Compare the previous selection and its trust inputs with the new selection. | `AAR-073-review-application` |
| `PR-scorchkit-review-acceptance-001` | Compare each interpretation to the original control report. Check each turn and subset independently before adding usage. Keep window availability outside the immutable evidence. | `AAR-072-review-acceptance` |
| `PR-scorchkit-status-windows-001` | Use the actual foreground terminal, compare both live captures and cleared histories, and require each rejection to match the intended reason. | `AAR-071-status-windows` |
| `PR-scorchkit-review-status-001` | Bind approval to the private snapshot and both public renderings. Compare each cumulative subset and its remainder before reporting a change. | `AAR-070-review-status` |
| `PR-scorchkit-saved-reconciliation-001` | Check the open cases and every outstanding control reason separately before and after a terminal event. | `AAR-069-saved-reconciliation` |
| `PR-scorchkit-private-baseline-001` | Check the reader binary and input digests independently of the control plan, saved review head and stopped snapshot. | `AAR-068-private-baseline` |
| `PR-scorchkit-callback-trial-001` | Match a child callback to its activity and stored turn digest. Inspect parent termination independently. | `AAR-067-callback-trial` |
| `PR-scorchkit-blue-rehearsal-001` | Record model availability, observed output and data access separately. | `AAR-066-blue-rehearsal` |
| `PR-scorchkit-review-check-001` | Compare the post-opinion panel across callbacks and coverage against the initial record. | `AAR-065-review-check` |
| `PR-scorchkit-omp-input-001` | Send plain text, a typo and a valid command to the installed panel. Check cleanup after exit. | `AAR-064-omp-input` |
| `PR-scorchkit-rehearsal-labels-001` | Name the fixture and its observed result together when changing the documented host. | `AAR-063-omp-docs` |
| `PR-scorchkit-omp-worker-001` | Declare model capabilities, observe actual tool exposure and enforce one accepted request per isolated child. Validate role and data independently of parent exit. | `AAR-062-omp-review` |
| `PR-scorchkit-omp-journal-001` | Bind the operator name to immutable intents and outcomes. Exercise termination during dispatch, a renamed round and removal of a valid tail. | `AAR-062-omp-review` |
| `PR-scorchkit-host-migration-001` | Bind legacy replay to the original origin. Compare totals across origins while requiring distinct case and chain identities. | `AAR-061-neutral-manager` |
| `PR-scorchkit-readme-round-001` | Exercise the published review example from a checkout and compare reviewer progress with verified controls after a single reply. | `AAR-060-readme-quickstart` |
| `PR-scorchkit-foundation-replay-001` | Replay the retained decision after a closeout, after independent verification and after one contradictory retest. Assert each affected part, the open count and the older checkpoint separately. | `AAR-059-foundation-rehearsal` |
| `PR-scorchkit-reader-admission-001` | Compare supplied records and their exact coverage against the current workflow before admitting an optional reader. Exercise empty and contradictory controls alongside the positive case. | `AAR-058-standalone-decisions` |
| `PR-scorchkit-host-release-001` | Bind the approved files and role mappings to a separate release ID. Measure effective files and each catalog independently. Keep operational authority separate. | `AAR-057-host-readiness` |
| `PR-scorchkit-private-handoff-001` | Normalize private text before deriving identities or rendering any copy. Hold retention on uncertain inventory or activity and keep dated context outside proof. | `AAR-056-private-review-context` |
| `PR-scorchkit-signed-repair-scope-001` | Sign the complete repair scope ID alongside the individual part and retain a failure on the affected revision. | `AAR-055-repair-scope` |
| `PR-scorchkit-handoff-history-001` | Bind a successor to its prior assignment, normalized opinion and reason. Preserve other assignments and exclude superseded opinions from the current tally. | `AAR-054-specialist-handoffs` |
| `PR-scorchkit-producer-withdrawal-001` | Bind producer measurements to both the approved plan and signed claim, then withdraw current reliance without rewriting historical checks. | `AAR-053-evidence-provenance` |
| `PR-scorchkit-current-claim-counts-001` | Count current case outcomes separately from historical decisions and distinct observation digests. | `AAR-052-replay-coverage` |
| `PR-scorchkit-foundation-trial-001` | Prove reusable review behavior on synthetic records first. Require separate evidence for product conclusions. | `AAR-051-foundation-roadmap` |
| `PR-scorchkit-evidence-coverage-001` | Check the expected input inventory and a complete end record before interpreting success. Preserve skipped dimensions and unknown coverage. | `AAR-050-review-roadmap` |
| `PR-scorchkit-specialist-round-001` | Reserve room for every reply before issuing assignments tied to an immutable base. | `AAR-049-specialist-review` |
| `PR-scorchkit-coordinated-review-001` | Prioritize adverse evidence before requesting missing inputs. Replay host events against a pinned snapshot without granting execution authority. | `AAR-048-coordinated-review` |
| `PR-scorchkit-review-coverage-report-001` | Link every historical citation, but invalidate a current pass only when that decision relied on replaced evidence. | `AAR-047-review-coverage-report` |
| `PR-scorchkit-review-fix-independence-001` | Verify the original change and attested identities before counting a separate approval. Keep subsequent contradictory results visible. | `AAR-046-review-fix-independence` |
| `PR-scorchkit-review-stop-records-001` | Bind stop notices to a saved snapshot. Deduplicate identical notifications without completing unresolved controls. | `AAR-045-review-stop-records` |
| `PR-scorchkit-review-specialist-notes-001` | Group disagreements by control and exact evidence digest. Do not let commentary alter control decisions. | `AAR-044-review-specialist-notes` |
| `PR-scorchkit-review-control-evidence-001` | Verify complete case sets against an independently pinned issuer and exact plan before accepting a reported pass. | `AAR-043-review-control-evidence` |
| `PR-scorchkit-review-input-coverage-001` | Index saved input matches by digest and keep source availability separate from inventory compatibility. | `AAR-042-review-input-coverage` |
| `PR-scorchkit-defensive-review-goals-001` | Bind review obligations before measuring availability. Preserve excluded questions with their reasons. | `AAR-041-defensive-review-goals` |
| `PR-scorchkit-cli-profile-001` | Forward only LLVM_PROFILE_FILE when isolating CLI tests. Check measured lines in each new file. | `AAR-040-imported-reviews` |
| `PR-scorchkit-external-review-claims-001` | Keep imported checks as hints. Bind each result to a case, change, revision and fresh evidence. | `AAR-040-imported-reviews` |
| `PR-scorchkit-surface-specific-guidance-001` | Check guidance against the exact published tools and model access on the intended surface. | `AAR-039-documentation-refresh` |
| `PR-scorchkit-policy-before-effects-001` | Authorize targets and effect classes before creating network clients or subprocesses. | `SECURITY.md` |
| `PR-scorchkit-gate-sequential-cargo-001` | Run Cargo gates sequentially. | `CONSTITUTION.md` §0 |
| `PR-scorchkit-integration-profile-scope-001` | Compare clean workspace coverage using both covered and measured lines. Cumulative development profiles may include abandoned runs. | `AAR-036-artex-exploration` |
| `PR-scorchkit-guest-freshness-001` | Verify new test names on a warm guest. Content parity alone cannot prove Cargo rebuilt the test executable. | `AAR-036-artex-exploration` |
| `PR-scorchkit-agent-functional-proof-001` | Exercise the changed public interface from an independent client. Record the command, input, expected behavior and observed result in the ticket notes. | `AAR-036-artex-exploration` |
| `PR-scorchkit-loopback-integration-001` | Integration tests that execute scans use loopback mocks and assert successful effects; a timeout is never an accepted test outcome. | `AAR-001-rustal-quality-workflow` |
| `PR-scorchkit-global-set-lock-001` | Tests and production operations defined over a database-wide due set serialize acquisition and prove concurrent callers do not duplicate work. | `AAR-001-rustal-quality-workflow` |
| `PR-scorchkit-gate-prerequisites-001` | Run the dependent delivery checks after the static prerequisites pass. | `AAR-001-rustal-quality-workflow` |
| `PR-scorchkit-observable-seams-001` | Extract policy decisions into pure asserted seams, but remove behavior-free delegates and retain one tested owner. | `AAR-001-rustal-quality-workflow` |
| `PR-scorchkit-executor-contract-001` | Route bounded external tools through one injectable context executor and assert every registry entry executes its declared invocation. | `AAR-001-rustal-quality-workflow` |
| `PR-scorchkit-derived-network-policy-001` | Authorize derived hostnames before DNS, every answer before use, and give protocol clients an authorized concrete connection when they would otherwise resolve again. | `AAR-001-rustal-quality-workflow` |
| `PR-scorchkit-doc-examples-contract-001` | Compile standalone examples against the public API whenever extension contexts, constructors, or registration seams change. | `AAR-001-rustal-quality-workflow` |
| `PR-scorchkit-provider-transport-quarantine-001` | Keep provider modules private, test-only, and unregistered until their authentication and service transports use ScorchKit policy. | `AAR-001-rustal-quality-workflow` |
| `PR-scorchkit-cli-options-observable-001` | Prove accepted profile and output options through scanner selection or artifact behavior, not parser-only tests. | `AAR-001-rustal-quality-workflow` |
| `PR-scorchkit-gate-worktree-scope-001` | Enumerate tracked and unignored worktree files before recursive formatters or linters can descend into `.git`. | `AAR-001-rustal-quality-workflow` |
| `PR-scorchkit-process-env-test-lock-001` | Serialize every library test that mutates process-wide environment variables through one crate-wide mutex. | `AAR-001-rustal-quality-workflow` |
| `PR-scorchkit-orthogonal-test-budget-001` | Give a fixture a bounded execution budget independent of the behavior under test unless deadline behavior is the assertion. | `AAR-001-rustal-quality-workflow` |
| `PR-scorchkit-test-shell-fixtures-001` | Run newly written shell fixtures through an explicit trusted shell instead of relying on temporary-file execute permissions. | `AAR-001-rustal-quality-workflow` |
| `PR-scorchkit-mutation-effect-observation-001` | Call effect-owning async commands in tests and observe their errors, state changes, or artifacts instead of relying only on helper tests. | `AAR-001-rustal-quality-workflow` |
| `PR-scorchkit-process-output-contract-001` | Test CLI and report output through the built process with asymmetric fixtures and exact semantic assertions. | `AAR-001-rustal-quality-workflow` |
| `PR-scorchkit-presentation-predicate-001` | Give repeated quiet and cardinality decisions one shared predicate owner with a complete truth table. | `AAR-001-rustal-quality-workflow` |
| `PR-scorchkit-archive-link-integrity-001` | Rewrite ticket/spec cross-links to their closed/completed destinations as part of the archive transition. | `AAR-001-rustal-quality-workflow` |
| `PR-scorchkit-bounded-process-exit-race-001` | Bound only a confirmed exited-child process-group permission race; return other live-child termination failures without an indefinite wait. | `AAR-001-rustal-quality-workflow` |
| `PR-scorchkit-cancellation-whole-lifecycle-001` | Race cancellation across central work and adjacent async effects, then check it before publishing success. | `AAR-002-shared-job-executor` |
| `PR-scorchkit-public-mode-dependency-contract-001` | Assert producer/consumer ordering through every public execution mode that owns a phase partition. | `AAR-002-shared-job-executor` |
| `PR-scorchkit-ticket-diff-baseline-001` | Verify the delivery receipt for the archived worktree before starting the next ticket. | `AAR-002-shared-job-executor` |
| `PR-scorchkit-git-hook-execution-contract-001` | Prove a repository hook through Git using its canonical checkout paths, and diagnose configured path, tracked mode, and checkout executability as separate readiness conditions. | `AAR-009-precommit-hook-enforcement` |
| `PR-scorchkit-enforcement-two-arm-proof-002` | Every enforcement integration shall prove both a rejected invalid case and an accepted valid case through the production entry point. | `AAR-009-precommit-hook-enforcement` |
| `PR-scorchkit-supported-host-semantic-assertions-003` | Cross-host tests shall assert executable and filesystem semantics, not a platform-specific symlink target name, and shell optionals read under `set -u` shall be initialized. | `AAR-009-precommit-hook-enforcement` |
| `PR-scorchkit-exact-readiness-observation-005` | In parallel async and process fixtures, wait on the exact asserted condition with a bounded orthogonal budget; readiness files require complete valid content. | `AAR-009-precommit-hook-enforcement` |
| `PR-scorchkit-store-invariants-falsification-001` | Enforce creation, replacement, transition, and lineage invariants inside every public store implementation and test direct callers against the shared contract. | `AAR-003-scan-job-lifecycle` |
| `PR-scorchkit-exact-failure-source-001` | When fail-closed branches share a status, assert the selected error or state rather than failure status alone. | `AAR-003-scan-job-lifecycle` |
| `PR-scorchkit-provider-consumption-validation-001` | Revalidate public provider envelopes and request-bound invariants where workflows consume them, regardless of adapter validation. | `AAR-004-typed-ai-provider-contracts` |
| `PR-scorchkit-host-workflow-tool-contract-001` | Bind every host-workflow input and output claim to the advertised MCP schema, immediate tool result, and an executing transport test. | `AAR-005-codex-first-plugin` |
| `PR-scorchkit-semantic-token-policy-check-001` | Enforce static phase boundaries on protected tool/effect tokens independently of surrounding prose, and prove alternate wording fails. | `AAR-005-codex-first-plugin` |
| `PR-scorchkit-attribution-not-authorization-001` | Keep transport principal and self-asserted client attribution separate from engagement grants; label trust explicitly and prove a privileged-looking client name cannot authorize an effect. | `AAR-006-mcp-contract-hardening` |
| `PR-scorchkit-effect-contract-single-source-001` | Let one exhaustive inventory own every tool's strongest behavior class, annotations, and response provenance, and fail router construction when names or counts drift. | `AAR-006-mcp-contract-hardening` |
| `PR-scorchkit-generated-metadata-exactness-001` | Pin generated titles and other presentation metadata with exact representative assertions in addition to semantic schema/flag tests. | `AAR-006-mcp-contract-hardening` |
| `PR-scorchkit-workspace-gate-scope-001` | When code moves into packages, include the new packages in integration checks, linting, Rustdoc, coverage, static analysis and dependency checks. | `AAR-007-workspace-crate-extraction` |
| `PR-scorchkit-facade-visibility-preservation-001` | Use explicit compatibility re-exports and negative visibility contracts when extraction crosses a private seam. | `AAR-007-workspace-crate-extraction` |
| `PR-scorchkit-package-metadata-lockstep-001` | Pin internal package versions to the root and make published CLI/schema metadata explicit when derive behavior depends on package ownership. | `AAR-007-workspace-crate-extraction` |
| `PR-scorchkit-default-catalog-explicit-compatibility-001` | Keep implicit host and profile catalogs application-only; require exact IDs or a named compatibility surface for retained non-core adapters. | `AAR-008-appsec-registry-adapters` |
| `PR-scorchkit-adapter-execution-descriptor-parity-001` | Assert every adapter descriptor's output, effect, provenance, and artifact claims against its concrete invocation and parser. | `AAR-008-appsec-registry-adapters` |
| `PR-scorchkit-credential-use-separate-grant-001` | Require a separate exact credential-use grant before an external adapter can inherit or receive credentials, even when its scan and subprocess effects are already allowed. | `AAR-008-appsec-registry-adapters` |
| `PR-scorchkit-parser-outcome-integrity-001` | Distinguish no records, valid findings, malformed records, and scanner-reported failure; never convert partial output into a clean result. | `AAR-008-appsec-registry-adapters` |
| `PR-scorchkit-scoped-tool-artifacts-001` | Give each external-tool run scoped owned artifacts and make descriptor ownership match cleanup behavior. | `AAR-008-appsec-registry-adapters` |
| `PR-scorchkit-canonical-evidence-identity-001` | Recursively canonicalize unordered structured evidence and length-prefix every identity component before hashing. | `AAR-010-appsec-evidence-v2` |
| `PR-scorchkit-identity-schema-label-parity-001` | Version and persist record schemas and identity algorithms separately, with exact storage round-trip assertions for both labels. | `AAR-010-appsec-evidence-v2` |
| `PR-scorchkit-public-evidence-revalidation-001` | Reapply redaction and normalization whenever public compatibility evidence crosses serialization, finding, report, or persistence boundaries. | `AAR-010-appsec-evidence-v2` |
| `PR-scorchkit-finding-observation-transaction-001` | Serialize equivalent finding identities and append distinct evidence/analysis inside one transaction guarded by the identity lock. | `AAR-010-appsec-evidence-v2` |
| `PR-scorchkit-untrusted-finding-channel-redaction-001` | Normalize and redact every untrusted description, evidence value, flow message, and tool diagnostic at construction and each durable/public projection. | `AAR-011-deep-sast-adapters` |
| `PR-scorchkit-analyzer-applicability-artifact-detection-001` | Derive applicability from bounded source/artifact discovery plus exact adapter capabilities; missing root manifests and empty declarations are not proof of coverage. | `AAR-011-deep-sast-adapters` |
| `PR-scorchkit-scan-coverage-projection-parity-001` | Project canonical module outcomes and degraded status through CLI, MCP, JSON, reports, and SARIF. | `AAR-011-deep-sast-adapters` |
| `PR-scorchkit-passive-analyzer-config-isolation-001` | Isolate passive analyzers with ScorchKit-owned configuration, state, environment, and outputs and disable target plugin/config discovery. | `AAR-011-deep-sast-adapters` |
| `PR-scorchkit-verified-artifact-single-read-001` | Make file-consuming scanners use an owned copy of the same bounded bytes whose identity and schema were verified. | `AAR-011-deep-sast-adapters` |
| `PR-scorchkit-offline-scan-refresh-separation-001` | Keep provider refresh outside scan execution; scans consume only explicit validated snapshots. | `AAR-012-application-supply-chain` |
| `PR-scorchkit-single-verified-sbom-001` | Generate one SBOM, validate and hash its bounded bytes once, and give consumers owned copies of those exact bytes. | `AAR-012-application-supply-chain` |
| `PR-scorchkit-cache-stage-ownership-001` | Give staged cache state an armed cleanup owner and transfer ownership only after verified atomic promotion. | `AAR-012-application-supply-chain` |
| `PR-scorchkit-aggregate-effect-budget-001` | Bound both each external object and the complete operation's object count and cumulative bytes. | `AAR-012-application-supply-chain` |
| `PR-scorchkit-source-artifact-coverage-separation-001` | Preserve declared source dependencies and shipped artifact contents as distinct coverage classes and correlate only supplied valid identities. | `AAR-012-application-supply-chain` |
| `PR-scorchkit-generated-dast-plan-001` | Compile external scanner plans only from already-authorized targets, local verified inputs, personas, phases, and bounded limits; arbitrary plans are context, not authority. | `AAR-013-authenticated-dast` |
| `PR-scorchkit-secretless-tool-version-probe-001` | Prove an executable and required version through a structurally secret-free environment before injecting credentials or scan-specific settings. | `AAR-013-authenticated-dast` |
| `PR-scorchkit-authenticated-dast-two-stage-proof-001` | Prove authenticated state before discovery and from final scanner evidence; missing or lost proof is a typed coverage gap. | `AAR-013-authenticated-dast` |
| `PR-scorchkit-operation-coverage-method-route-001` | Claim schema-operation coverage only from bounded traffic that matches both HTTP method and normalized route template. | `AAR-013-authenticated-dast` |
| `PR-scorchkit-artifact-entry-all-types-001` | Count every non-root filesystem entry against recursive artifact limits, follow only real directories, and sum only regular-file bytes. | `AAR-013-authenticated-dast` |
| `PR-scorchkit-authorize-validate-consume-one-handle-001` | Bind local-input authorization, validation, and byte consumption to one no-follow file handle and recheck its identity. | `AAR-014-trusted-nuclei` |
| `PR-scorchkit-adapter-terminal-state-authority-001` | Derive module and scan terminal state from typed adapter assessments and assert status plus lifecycle events in every runner mode. | `AAR-014-trusted-nuclei` |
| `PR-scorchkit-preprocess-budget-composition-001` | Reserve fixed workspace cost and accumulate all trusted input bytes and entries before creating artifacts or a subprocess. | `AAR-014-trusted-nuclei` |
| `PR-scorchkit-compound-guard-boundaries-001` | Assert each independent predicate and exact boundary; use typed flag unions when bitwise alternatives are behaviorally equivalent. | `AAR-014-trusted-nuclei` |
| `PR-scorchkit-proof-evidence-own-provenance-001` | Evaluate proof conditions from each evidence record's own provenance and combine records only after explicit comparability checks. | `AAR-015-source-runtime-correlation` |
| `PR-scorchkit-transition-audit-reconstruction-001` | Persist every state-changing outcome, coverage decision, condition, evidence reference, and time, and rebuild transition identity on read. | `AAR-015-source-runtime-correlation` |
| `PR-scorchkit-correlation-work-budget-001` | Bound input count, nested detail size, pair evaluations, and output count independently in many-to-many correlation. | `AAR-015-source-runtime-correlation` |
| `PR-scorchkit-durable-canonical-parity-001` | Compare canonical raw JSON with every duplicated identity, schema, time, and projection column at durable API boundaries. | `AAR-015-source-runtime-correlation` |
| `PR-scorchkit-correlation-facet-strength-001` | Classify correlation facets by evidentiary strength; generic method or weakness matches cannot prove reachability alone. | `AAR-015-source-runtime-correlation` |
| `PR-scorchkit-projection-validate-canonical-001` | Validate nested records, ordering, identities, state, and coverage before every public projection. | `AAR-015-source-runtime-correlation` |
| `PR-scorchkit-declared-evidence-must-match-001` | Require every completed scenario to prove each declared evidence class with typed matching records at executor and durable boundaries. | `AAR-016-application-pentest` |
| `PR-scorchkit-native-response-byte-ceiling-001` | Consume decoded target responses through one hard byte-ceiling primitive; direct whole-body scanner reads are forbidden. | `AAR-016-application-pentest` |
| `PR-scorchkit-runtime-evidence-link-compatibility-001` | Attach manual runtime evidence only when project, canonical origin, route, and parameter match inside one transaction. | `AAR-016-application-pentest` |
| `PR-scorchkit-isolated-runtime-scope-fixture-001` | Derive request paths, authorization scope, and expected canonical roots from the runtime checkout in isolated-worktree tests. | `AAR-017-codex-appsec-workflows` |
| `PR-scorchkit-workflow-boundary-truth-table-001` | Assert every workflow alias, exact limit, gap predicate, stable identity, and engine requirement directly. | `AAR-017-codex-appsec-workflows` |
| `PR-scorchkit-workflow-gap-no-broad-substitution-001` | Preserve unsupported exact selectors as typed gaps and require a separate explicit choice before broader execution. | `AAR-017-codex-appsec-workflows` |
| `PR-scorchkit-public-census-contract-001` | Bind every repeated current public capability census to an executable documentation-parity test sourced from the registry contract. | `AAR-018-public-documentation-sync` |
| `PR-scorchkit-ci-engagement-run-identity-001` | Give each CI engagement a fresh run identifier while keeping authorization in explicit scope, capability, and effect grants. | `AAR-018-public-documentation-sync` |
| `PR-scorchkit-site-executable-scratch-001` | Validate an exact website source copy on disposable executable local scratch when the shared workspace cannot execute native JavaScript build helpers. | `AAR-018-public-documentation-sync` |
| `PR-scorchkit-model-access-claim-boundary-001` | Public host/model claims must distinguish model access and selection from engine authorization and scanner evidence, and link the current official access source. | `AAR-019-daybreak-codex-website` |
| `PR-scorchkit-local-api-principal-boundary-001` | Establish a local API principal through an operating-system-protected transport or explicit authentication; loopback location and client-supplied identity metadata are not authority. | `AAR-020-post-release-platform-roadmap` |
| `PR-scorchkit-extension-persistence-boundary-001` | Make third-party extensions return typed proposals and evidence through engine validation; never expose database, canonical-path, or finding-state handles that bypass engine-owned persistence. | `AAR-020-post-release-platform-roadmap` |
| `PR-scorchkit-local-frontend-bind-boundary-001` | Before team identity and isolation exist, bind optional local frontends only to loopback or an operating-system-protected local socket and reject non-loopback listeners. | `AAR-020-post-release-platform-roadmap` |
| `PR-scorchkit-effect-lease-covers-deadline-001` | Size ownership leases to cover the complete external-effect deadline plus a bounded commit margin. | `AAR-021-policy-webhooks` |
| `PR-scorchkit-durable-effect-idempotency-001` | Give every durable at-least-once external effect stable operation and attempt identities that receivers can use for deduplication. | `AAR-021-policy-webhooks` |
| `PR-scorchkit-durable-worker-foreground-separation-001` | Foreground scans await only durable enqueue; background or explicit worker owners perform bounded network attempts. | `AAR-021-policy-webhooks` |
| `PR-scorchkit-shared-db-fixture-recovery-001` | Shared-database tests remove only their own abandoned fixtures and never infer record membership from an arbitrarily small global page. | `AAR-021-policy-webhooks` |
| `PR-scorchkit-remote-session-principal-001` | Authenticate and select a principal-specific session manager before stateful protocol routing; client and session metadata never select authority. | `AAR-022-authenticated-remote-mcp` |
| `PR-scorchkit-remote-request-lifecycle-001` | Recheck the bound engagement at host composition and every authenticated request, scrub credentials before downstream routing, and bound body reads; the trusted proxy owns pre-header connection budgets. | `AAR-022-authenticated-remote-mcp` |
| `PR-scorchkit-rejected-session-cleanup-001` | Reconcile session IDs around stateful initialization and close every newly allocated session when the response does not establish it. | `AAR-022-authenticated-remote-mcp` |
| `PR-scorchkit-bounded-validator-mutation-table-001` | Test serde defaults, safe projections, unique exact collection ceilings, each compound clause, and thin lifecycle wrapper behavior independently. | `AAR-022-authenticated-remote-mcp` |
| `PR-scorchkit-target-inactive-mutation-files-001` | Exercise platform-specific process and filesystem behavior through native CI on each supported platform. | `AAR-023-windows-process-owner` |
| `PR-scorchkit-owned-process-accessor-contract-001` | Directly assert every owned-child pipe accessor and the direct-child identity used by wait and cleanup. | `AAR-023-windows-process-owner` |
| `PR-scorchkit-descendant-owner-drop-order-001` | Destroy the whole-tree owner before the direct-child fallback and pin declaration-order cleanup with a semantic descendant-exit test. | `AAR-023-windows-process-owner` |
| `PR-scorchkit-dependency-lock-activation-separation-001` | For dependency retirement, test lockfile advisory presence, active reverse edges, and enabled features as separate properties. | `AAR-024-dependency-debt` |
| `PR-scorchkit-transitive-platform-feature-contract-001` | When an upgraded dependency obtains local identity or platform configuration through a transitive crate with defaults off, declare the minimum platform feature and test the semantic value. | `AAR-024-dependency-debt` |
| `PR-scorchkit-config-parser-error-layering-001` | Exercise each wrapped configuration-parser rejection layer with credential-shaped input and assert redacted, compatible public diagnostics. | `AAR-024-dependency-debt` |
| `PR-scorchkit-validation-evidence-before-receipt-001` | Populate tracked validation evidence before the receipt-producing gate, transition immediately after green, and reserve final archive outcomes for the required delivery rerun. | `AAR-024-dependency-debt` |
| `PR-scorchkit-shell-validator-accumulate-state-001` | Stream validators with finalization blocks accumulate invalid state and decide success once at the end, with empty, blank, duplicate, and valid fixtures. | `AAR-025-quality-ratchet` |
| `PR-scorchkit-release-target-header-binding-001` | Bind release target names and digests to bounded executable-format and architecture checks at build, assembly, and readback. | `AAR-026-reproducible-releases` |
| `PR-scorchkit-release-toolchain-effect-pin-001` | Select the exact release toolchain for metadata resolution, component/target installation, and compilation rather than inferring it from a later working directory. | `AAR-026-reproducible-releases` |
| `PR-scorchkit-expected-failure-transition-proof-001` | Expected-failure integration tests observe the intended committed marker or state transition in addition to a failure status. | `AAR-026-reproducible-releases` |
| `PR-scorchkit-restore-integrity-before-effect-001` | Verify snapshot identity immediately before restore and after consumption, and restore only into a separately bounded destination. | `AAR-026-reproducible-releases` |

| `PR-scorchkit-control-recovery-exact-candidate-001` | Materialize one bounded sentinel-checked recovery candidate set, authorize every target in that set, and mutate only those exact identities. | `AAR-027-control-api` |
| `PR-scorchkit-secretless-control-target-001` | Revalidate stored and new control targets as canonical secretless URLs before persistence, public projection, or lifecycle continuation. | `AAR-027-control-api` |
| `PR-scorchkit-immutable-store-pagination-001` | Implement continuation at the store with immutable ordered keys and explicit missing-cursor failure; never page a capped compatibility collection. | `AAR-027-control-api` |
| `PR-scorchkit-guest-feature-graph-portability-001` | Compile the portable guest feature graph and standalone example for the real guest target with host defaults disabled. | `AAR-028-extension-runtime` |
| `PR-scorchkit-dynamic-catalog-global-identity-001` | Claim identities in one set spanning every built-in and dynamic catalog entry before publishing any result. | `AAR-028-extension-runtime` |
| `PR-scorchkit-wasm-resource-dimensions-001` | Bound both the count and capacity of every independently limited WebAssembly resource and test oversized instantiation. | `AAR-028-extension-runtime` |
| `PR-scorchkit-extension-host-reachability-001` | Every advertised extension capability needs a bounded authorized host seam plus allowed and denied end-to-end tests. | `AAR-028-extension-runtime` |
| `PR-scorchkit-multitoken-secret-redaction-001` | Treat scheme plus credential as one sensitive range in assignment-shaped and header-shaped redaction fixtures. | `AAR-028-extension-runtime` |
| `PR-scorchkit-lifecycle-authority-monotonic-001` | Carry one sealed mutable authority ceiling through a lifecycle; accepted narrowing constrains every later phase. | `AAR-029-typed-run-pipeline` |
| `PR-scorchkit-source-before-derived-publication-001` | Durably publish canonical source records before processor outcomes or derived proposals that reference them. | `AAR-029-typed-run-pipeline` |
| `PR-scorchkit-database-auth-preflight-001` | Authenticate an exact database URL before a long delivery gate; readiness and container initialization metadata are insufficient. | `AAR-029-typed-run-pipeline` |
| `PR-scorchkit-public-typed-canonical-redaction-001` | Treat public typed structs as constructible without their safe constructors; require canonical redaction again at every consumer, durable, and public boundary. | `AAR-030-model-analysis` |
| `PR-scorchkit-review-reference-secrets-001` | Reject credential assignments in opaque review IDs during compilation and restore. Test ordinary namespaced IDs and a credential-bearing reference in a snapshot with a matching digest. | `AAR-036-artex-exploration` |
| `PR-scorchkit-declared-review-goal-001` | Check the identity and objective of each declared goal across revisions, including goals with no dependent questions. | `AAR-036-artex-exploration` |
| `PR-scorchkit-immutable-corpus-exact-validation-001` | Validate a versioned built-in evaluation corpus against its complete immutable case metadata, expected answers, and refusal requirements, not only schema and class coverage. | `AAR-030-model-analysis` |
| `PR-scorchkit-serialized-envelope-budget-001` | Enforce transport input ceilings over the complete serialized envelope after field-level bounds; payload sums do not account for framing and metadata overhead. | `AAR-030-model-analysis` |
| `PR-scorchkit-child-projection-canonical-order-001` | Load append-preserved child records in the same unique ordering used by canonical root normalization before reattaching them to a public document. | `AAR-030-model-analysis` |
| `PR-scorchkit-validate-before-select-duplicate-001` | Validate a complete bounded canonical child ledger before duplicated columns decide relevance, filtering, or visibility. | `AAR-031-finding-triage` |
| `PR-scorchkit-history-not-latest-reconstruction-001` | Reconstruct append-only decisions from their preserved inputs and cited provenance, never from a mutable latest snapshot. | `AAR-031-finding-triage` |
| `PR-scorchkit-append-bound-lock-order-001` | Give every bounded append-only child the same read and write ceiling, and document one global lock order across aggregate, project, and member rows. | `AAR-031-finding-triage` |
| `PR-scorchkit-selector-invariant-test-seam-001` | Keep selector-guaranteed defensive projection checks independently falsifiable through test-only row injection or an equivalent pure validation seam. | `AAR-031-finding-triage` |
| `PR-scorchkit-optional-uri-component-extractor-001` | When a URI component is optional, test its complete absence and do not use an extractor that requires it merely because decoded fields are optional. | `AAR-033-rustal-console` |
| `PR-scorchkit-framework-form-roundtrip-001` | Round-trip every generated scalar and collection form through the exact production framework decoder; use one bounded structured field when repeated keys are unsupported. | `AAR-033-rustal-console` |
| `PR-scorchkit-browser-header-guard-composition-001` | Prove the complete response-header and request-guard set with a successful real-browser mutation as well as rejection cases. | `AAR-033-rustal-console` |
| `PR-scorchkit-adversarial-responsive-content-001` | Render long canonical untrusted strings across mobile, forced-color, and reduced-motion profiles and assert overflow and active-markup absence. | `AAR-033-rustal-console` |
| `PR-scorchkit-typed-sse-cursor-reset-001` | Recover event continuity only from an authenticated typed expired/future cursor response with validated bounds, clearing the mirror before adopting the new baseline. | `AAR-033-rustal-console` |
| `PR-scorchkit-sse-frame-streaming-bound-001` | Enforce SSE limits per decoded frame across arbitrary chunk boundaries and test aggregate chunks larger than one valid frame. | `AAR-033-rustal-console` |
| `PR-scorchkit-loopback-credential-no-proxy-001` | Disable ambient proxy discovery on every literal-loopback client that carries credentials, in addition to denying redirects and DNS names. | `AAR-033-rustal-console` |
| `PR-scorchkit-closed-presentation-token-001` | Map untrusted display values through a closed vocabulary before using them as CSS classes, IDs, selectors, or token lists. | `AAR-033-rustal-console` |
| `PR-scorchkit-adapter-error-provenance-001` | Preserve local validation, transport/integrity, and authenticated-service error classes through adapters and prove whether rejection reached the next boundary. | `AAR-033-rustal-console` |
| `PR-scorchkit-optional-app-gate-parity-001` | Wire out-of-workspace app format, lint, tests, audit, dependency hygiene, generated-tree exclusions, and UI evidence into appropriately ordered root lanes. | `AAR-033-rustal-console` |
| `PR-scorchkit-immutable-object-publication-001` | Publish encrypted objects as immutable digest-addressed versions and reconcile retirement through a durable transactional deletion ledger. | `AAR-034-team-suite` |
| `PR-scorchkit-cell-service-exclusive-lease-001` | Hold one database-scoped connection-lifetime lease for every service cell whose correctness includes process-local journals, quotas, or admission state. | `AAR-034-team-suite` |
| `PR-scorchkit-resolved-secret-uniqueness-001` | Compare resolved credential and key values across isolation cells at startup, then zeroize the comparison state. | `AAR-034-team-suite` |
| `PR-scorchkit-pinned-sibling-validation-mirror-001` | Superseded for the console by TICKET-090. Use the [repository-local console setup](../../../apps/scorchkit-console/README.md#prepare-the-console-dependency) and validate the original tree directly. | `AAR-034-team-suite` |
| `PR-scorchkit-package-database-env-boundary-001` | Expose each database URL only to the package or test lane that owns it, especially when one gate builds independent SQLx consumers. | `AAR-034-team-suite` |
| `PR-scorchkit-approval-preview-exact-binding-001` | Bind approval to the exact candidate and normalized-diff digests returned by inspection, and reject either mismatch before durable publication. | `AAR-035-extension-catalog` |
| `PR-scorchkit-durable-lifecycle-single-writer-001` | Serialize approval and pointer transitions with one cross-process lock, and require an append-preserved approval transition before activation. | `AAR-035-extension-catalog` |
| `PR-scorchkit-monotonic-sequence-payload-binding-001` | Store the exact payload digest with every accepted highest sequence and treat same-sequence digest changes as equivocation. | `AAR-035-extension-catalog` |
| `PR-scorchkit-configured-source-absence-identity-001` | Determine offline status with no-follow metadata and accept only exact not-found as absence; validate every present object through the normal source boundary. | `AAR-035-extension-catalog` |
| `PR-scorchkit-state-history-reconstruction-001` | Reconstruct bounded durable pointers from the full append-preserved transition ledger and compare the result to every published pointer. | `AAR-035-extension-catalog` |
| `PR-scorchkit-platform-branch-mutation-seam-001` | Exercise platform-conditioned security behavior through its public interface on the supported host. | `AAR-035-extension-catalog` |

## Register

| ID | Kind | Source |
|---|---|---|
| `BF-scorchkit-readme-path-001` | The first CLI example assumed a binary on PATH after a source build. | `AAR-060-readme-quickstart` |
| `BF-scorchkit-cleared-cli-profile-001` | The subprocess lost its coverage destination when the test cleared its environment. | `AAR-040-imported-reviews` |
| `BF-scorchkit-null-pending-001` | Distinguish an explicit unknown processing flag from false and an omitted field. | `AAR-040-imported-reviews` |
| `BF-scorchkit-stale-workflow-docs-001` | Workflow instructions outlived published planning operations. | `AAR-039-documentation-refresh` |
| `BF-scorchkit-scheduler-n-squared-001` | bug | `AAR-001-rustal-quality-workflow` |
| `BF-scorchkit-websocket-second-resolution-001` | bug | `AAR-001-rustal-quality-workflow` |
| `BF-scorchkit-test-environment-race-001` | bug | `AAR-001-rustal-quality-workflow` |
| `BF-scorchkit-orthogonal-test-timeout-001` | bug | `AAR-001-rustal-quality-workflow` |
| `BF-scorchkit-mutants-temp-script-spawn-001` | bug | `AAR-001-rustal-quality-workflow` |
| `BF-scorchkit-mutants-incomplete-score-001` | bug | `AAR-001-rustal-quality-workflow` |
| `BF-scorchkit-mutation-effect-erasure-001` | bug | `AAR-001-rustal-quality-workflow` |
| `BF-scorchkit-report-output-symmetry-001` | bug | `AAR-001-rustal-quality-workflow` |
| `BF-scorchkit-mutation-rescan-cost-001` | process failure | `AAR-001-rustal-quality-workflow` |
| `BF-scorchkit-exited-child-killpg-race-001` | bug | `AAR-001-rustal-quality-workflow` |
| `AD-scorchkit-focused-repair-receipt-001` | architecture decision | `CONSTITUTION.md` §19 |
| `BF-scorchkit-borrowed-future-inference-001` | build failure | `AAR-002-shared-job-executor` |
| `BF-scorchkit-cancellation-lifecycle-gap-001` | bug | `AAR-002-shared-job-executor` |
| `BF-scorchkit-success-before-final-conversion-001` | integrity bug | `AAR-002-shared-job-executor` |
| `BF-scorchkit-public-mode-proof-gap-001` | test gap | `AAR-002-shared-job-executor` |
| `BF-scorchkit-accumulated-diff-mutation-scope-001` | process failure | `AAR-002-shared-job-executor` |
| `AD-scorchkit-boxed-borrowed-jobs-001` | architecture decision | `AAR-002-shared-job-executor` |
| `BF-scorchkit-job-owner-drop-001` | lifecycle bug | `AAR-003-scan-job-lifecycle` |
| `BF-scorchkit-concurrent-cancel-same-state-001` | concurrency bug | `AAR-003-scan-job-lifecycle` |
| `BF-scorchkit-resume-fork-001` | integrity bug | `AAR-003-scan-job-lifecycle` |
| `BF-scorchkit-ambiguous-failure-source-001` | test gap | `AAR-003-scan-job-lifecycle` |
| `BF-scorchkit-focused-evidence-ticket-coupling-001` | process failure | `AAR-003-scan-job-lifecycle` |
| `BF-scorchkit-provider-envelope-bypass-001` | contract bug | `AAR-004-typed-ai-provider-contracts` |
| `BF-scorchkit-empty-survivor-proof-gap-001` | process failure | `AAR-004-typed-ai-provider-contracts` |
| `BF-scorchkit-project-scan-contract-gap-001` | contract bug | `AAR-005-codex-first-plugin` |
| `BF-scorchkit-plugin-phase-verb-bypass-001` | test gap | `AAR-005-codex-first-plugin` |
| `BF-scorchkit-rmcp-private-router-context-001` | verification-plan gap | `AAR-006-mcp-contract-hardening` |
| `BF-scorchkit-generated-tool-title-gap-001` | test gap | `AAR-006-mcp-contract-hardening` |
| `BF-scorchkit-workspace-gate-root-only-001` | verification gap | `AAR-007-workspace-crate-extraction` |
| `BF-scorchkit-facade-glob-visibility-001` | public API bug | `AAR-007-workspace-crate-extraction` |
| `BF-scorchkit-package-derived-metadata-drift-001` | compatibility bug | `AAR-007-workspace-crate-extraction` |
| `BF-scorchkit-code-move-diff-inflation-001` | process failure | `AAR-007-workspace-crate-extraction` |
| `BF-scorchkit-nextest-empty-workspace-suites-001` | verification-plan gap | `AAR-007-workspace-crate-extraction` |
| `BF-scorchkit-adapter-output-contract-drift-001` | contract bug | `AAR-008-appsec-registry-adapters` |
| `BF-scorchkit-explicit-profile-bypass-001` | authorization bug | `AAR-008-appsec-registry-adapters` |
| `BF-scorchkit-ambient-credential-adapter-001` | authorization bug | `AAR-008-appsec-registry-adapters` |
| `BF-scorchkit-parser-no-findings-conflation-001` | evidence-integrity bug | `AAR-008-appsec-registry-adapters` |
| `BF-scorchkit-shared-tool-tempdir-001` | artifact-isolation bug | `AAR-008-appsec-registry-adapters` |
| `BF-scorchkit-hook-wired-not-ready-001` | delivery-integrity bug | `AAR-009-precommit-hook-enforcement` |
| `BF-scorchkit-hook-valid-receipt-rejected-002` | delivery-integrity bug | `AAR-009-precommit-hook-enforcement` |
| `BF-scorchkit-linux-portability-validation-003` | portability bug | `AAR-009-precommit-hook-enforcement` |
| `BF-scorchkit-empty-diff-mutation-artifacts-004` | verification bug | `AAR-009-precommit-hook-enforcement` |
| `BF-scorchkit-parallel-readiness-races-005` | test reliability bug | `AAR-009-precommit-hook-enforcement` |
| `BF-scorchkit-evidence-map-identity-nondeterminism-001` | evidence-integrity bug | `AAR-010-appsec-evidence-v2` |
| `BF-scorchkit-identity-schema-label-drift-001` | persistence-contract bug | `AAR-010-appsec-evidence-v2` |
| `BF-scorchkit-correlation-delimiter-collision-001` | identity-integrity bug | `AAR-010-appsec-evidence-v2` |
| `BF-scorchkit-public-evidence-redaction-bypass-001` | secret-handling bug | `AAR-010-appsec-evidence-v2` |
| `BF-scorchkit-mutation-incidental-normalization-001` | test-gap bug | `AAR-010-appsec-evidence-v2` |
| `BF-scorchkit-finding-channel-redaction-gaps-001` | secret-handling bug | `AAR-011-deep-sast-adapters` |
| `BF-scorchkit-manifest-only-analyzer-applicability-001` | coverage-integrity bug | `AAR-011-deep-sast-adapters` |
| `BF-scorchkit-unsupported-language-clean-coverage-001` | coverage-integrity bug | `AAR-011-deep-sast-adapters` |
| `BF-scorchkit-failed-scan-success-projection-001` | evidence-integrity bug | `AAR-011-deep-sast-adapters` |
| `BF-scorchkit-passive-analyzer-target-config-001` | process-isolation bug | `AAR-011-deep-sast-adapters` |
| `BF-scorchkit-parser-empty-failure-conflation-001` | evidence-integrity bug | `AAR-011-deep-sast-adapters` |
| `BF-scorchkit-pinned-rule-reopen-race-001` | provenance-integrity bug | `AAR-011-deep-sast-adapters` |
| `BF-scorchkit-module-mutation-function-null-001` | verification bug | `AAR-011-deep-sast-adapters` |
| `BF-scorchkit-refresh-stage-orphan-001` | cache-lifecycle bug | `AAR-012-application-supply-chain` |
| `BF-scorchkit-aggregate-provider-limit-gap-001` | effect-budget bug | `AAR-012-application-supply-chain` |
| `BF-scorchkit-tool-report-file-unbounded-001` | process-output bug | `AAR-012-application-supply-chain` |
| `BF-scorchkit-empty-artifact-profile-success-001` | coverage-integrity bug | `AAR-012-application-supply-chain` |
| `BF-scorchkit-zap-port-zero-001` | process-isolation bug | `AAR-013-authenticated-dast` |
| `BF-scorchkit-version-probe-secret-leak-001` | credential-boundary bug | `AAR-013-authenticated-dast` |
| `BF-scorchkit-url-only-operation-coverage-001` | coverage-integrity bug | `AAR-013-authenticated-dast` |
| `BF-scorchkit-graphql-import-variant-001` | schema-boundary bug | `AAR-013-authenticated-dast` |
| `BF-scorchkit-artifact-entry-undercount-001` | resource-budget bug | `AAR-013-authenticated-dast` |
| `BF-scorchkit-trusted-input-reopen-race-001` | provenance-integrity bug | `AAR-014-trusted-nuclei` |
| `BF-scorchkit-adapter-incomplete-status-elevation-001` | coverage-integrity bug | `AAR-014-trusted-nuclei` |
| `BF-scorchkit-preprocess-aggregate-budget-gap-001` | resource-budget bug | `AAR-014-trusted-nuclei` |
| `BF-scorchkit-address-authorization-artifact-order-001` | authorization-order bug | `AAR-014-trusted-nuclei` |
| `BF-scorchkit-compound-guard-mutation-gap-001` | test-gap bug | `AAR-014-trusted-nuclei` |
| `BF-scorchkit-evidence-provenance-splice-001` | evidence-integrity bug | `AAR-015-source-runtime-correlation` |
| `BF-scorchkit-transition-audit-erasure-001` | audit-integrity bug | `AAR-015-source-runtime-correlation` |
| `BF-scorchkit-correlation-cross-product-budget-001` | resource-budget bug | `AAR-015-source-runtime-correlation` |
| `BF-scorchkit-durable-raw-column-divergence-001` | persistence-integrity bug | `AAR-015-source-runtime-correlation` |
| `BF-scorchkit-method-only-correlation-001` | correlation-integrity bug | `AAR-015-source-runtime-correlation` |
| `BF-scorchkit-report-before-validation-001` | projection-integrity bug | `AAR-015-source-runtime-correlation` |
| `BF-scorchkit-status-only-persona-certification-001` | evidence-integrity bug | `AAR-016-application-pentest` |
| `BF-scorchkit-native-response-unbounded-001` | resource-budget bug | `AAR-016-application-pentest` |
| `BF-scorchkit-application-scan-split-transaction-001` | persistence-integrity bug | `AAR-016-application-pentest` |
| `BF-scorchkit-ambient-cargo-target-worker-sharing-001` | build-isolation bug | `AAR-017-codex-appsec-workflows` |
| `BF-scorchkit-compile-runtime-scope-mismatch-001` | test-isolation bug | `AAR-017-codex-appsec-workflows` |
| `BF-scorchkit-workflow-boundary-mutation-gap-001` | test-gap bug | `AAR-017-codex-appsec-workflows` |
| `BF-scorchkit-public-census-drift-001` | documentation-integrity bug | `AAR-018-public-documentation-sync` |
| `BF-scorchkit-shared-mount-site-builder-exec-001` | build-environment failure | `AAR-018-public-documentation-sync` |
| `BF-scorchkit-webhook-lease-shorter-effect-001` | concurrency bug | `AAR-021-policy-webhooks` |
| `BF-scorchkit-shared-queue-test-page-assumption-001` | test reliability bug | `AAR-021-policy-webhooks` |
| `BF-scorchkit-webhook-mutation-state-gap-001` | test-gap bug | `AAR-021-policy-webhooks` |
| `BF-scorchkit-rejected-mcp-init-session-leak-001` | session-capacity bug | `AAR-022-authenticated-remote-mcp` |
| `BF-scorchkit-remote-engagement-expiry-gap-001` | authorization-lifecycle bug | `AAR-022-authenticated-remote-mcp` |
| `BF-scorchkit-remote-authorization-header-retention-001` | credential-boundary bug | `AAR-022-authenticated-remote-mcp` |
| `BF-scorchkit-remote-validator-mutation-gap-001` | test-gap bug | `AAR-022-authenticated-remote-mcp` |
| `BF-scorchkit-cli-zero-test-inventory-stale-001` | verification-plan gap | `AAR-022-authenticated-remote-mcp` |
| `BF-scorchkit-linux-mutation-windows-target-001` | mutation-measurement failure | `AAR-023-windows-process-owner` |
| `BF-scorchkit-owned-process-accessor-mutation-001` | test-gap bug | `AAR-023-windows-process-owner` |
| `BF-scorchkit-redundant-owned-process-drop-001` | lifecycle-design duplication | `AAR-023-windows-process-owner` |
| `BF-scorchkit-transitive-platform-stub-001` | compatibility bug | `AAR-024-dependency-debt` |
| `BF-scorchkit-optional-lock-activation-assumption-001` | verification-plan gap | `AAR-024-dependency-debt` |
| `BF-scorchkit-layered-config-error-redaction-001` | security test gap | `AAR-024-dependency-debt` |
| `BF-scorchkit-validation-note-receipt-drift-001` | process failure | `AAR-024-dependency-debt` |
| `BF-scorchkit-partial-mutation-survivor-overstatement-001` | mutation-measurement failure | `AAR-025-quality-ratchet` |
| `BF-scorchkit-awk-end-status-overwrite-001` | validation bug | `AAR-025-quality-ratchet` |
| `BF-scorchkit-release-filename-platform-substitution-001` | release-integrity bug | `AAR-026-reproducible-releases` |
| `BF-scorchkit-release-runner-default-toolchain-001` | reproducibility bug | `AAR-026-reproducible-releases` |
| `BF-scorchkit-postgres-expected-error-conflation-001` | recovery-test bug | `AAR-026-reproducible-releases` |
| `BF-scorchkit-snapshot-post-effect-verification-001` | recovery-integrity bug | `AAR-026-reproducible-releases` |
| `BF-scorchkit-control-recovery-moving-candidate-001` | authorization-order bug | `AAR-027-control-api` |
| `BF-scorchkit-control-url-secret-roundtrip-001` | secret-handling bug | `AAR-027-control-api` |
| `BF-scorchkit-control-materialized-page-tail-001` | resource-bound bug | `AAR-027-control-api` |
| `BF-scorchkit-focused-baseline-overwrite-001` | mutation-evidence failure | `AAR-027-control-api` |
| `BF-scorchkit-guest-host-dependency-leak-001` | build-isolation bug | `AAR-028-extension-runtime` |
| `BF-scorchkit-dynamic-catalog-identity-split-001` | catalog-integrity bug | `AAR-028-extension-runtime` |
| `BF-scorchkit-wasm-table-capacity-gap-001` | resource-budget bug | `AAR-028-extension-runtime` |
| `BF-scorchkit-extension-capability-unreachable-001` | contract-reachability bug | `AAR-028-extension-runtime` |
| `BF-scorchkit-bearer-assignment-redaction-tail-001` | secret-handling bug | `AAR-028-extension-runtime` |
| `BF-scorchkit-lifecycle-authority-reconstruction-001` | authorization bug | `AAR-029-typed-run-pipeline` |
| `BF-scorchkit-derived-event-before-source-001` | provenance-order bug | `AAR-029-typed-run-pipeline` |
| `BF-scorchkit-postgres-init-env-auth-drift-001` | delivery-environment failure | `AAR-029-typed-run-pipeline` |
| `BF-scorchkit-model-typed-redaction-bypass-001` | secret-handling bug | `AAR-030-model-analysis` |
| `BF-scorchkit-versioned-corpus-metadata-drift-001` | evaluation-integrity bug | `AAR-030-model-analysis` |
| `BF-scorchkit-envelope-overhead-budget-gap-001` | resource-budget bug | `AAR-030-model-analysis` |
| `BF-scorchkit-analysis-child-order-drift-001` | projection-integrity bug | `AAR-030-model-analysis` |
| `BF-scorchkit-unvalidated-suppression-selector-001` | projection-integrity bug | `AAR-031-finding-triage` |
| `BF-scorchkit-latest-state-history-revalidation-001` | historical-integrity bug | `AAR-031-finding-triage` |
| `BF-scorchkit-append-bound-lock-order-001` | concurrency and resource-bound bug | `AAR-031-finding-triage` |
| `BF-scorchkit-selector-invariant-mutation-gap-001` | test-gap bug | `AAR-031-finding-triage` |
| `BF-scorchkit-ui-fixture-projection-drift-001` | projection test gap | `AAR-032-conversation-workbench` |
| `BF-scorchkit-loopback-harness-event-loop-starvation-001` | test harness failure | `AAR-032-conversation-workbench` |
| `PR-scorchkit-ui-fixture-canonical-shape-001` | Derive interactive-view fixtures from the exact serialized public DTO and pin every consumed path against the canonical producer contract. | `AAR-032-conversation-workbench` |
| `PR-scorchkit-loopback-harness-nonblocking-driver-001` | Drive clients asynchronously when the test process owns the loopback fixture server they consume. | `AAR-032-conversation-workbench` |
| `BF-scorchkit-rustal-optional-query-extractor-001` | framework integration bug | `AAR-033-rustal-console` |
| `BF-scorchkit-form-sequence-decoder-001` | framework integration bug | `AAR-033-rustal-console` |
| `BF-scorchkit-referrer-origin-guard-conflict-001` | browser security integration bug | `AAR-033-rustal-console` |
| `BF-scorchkit-flex-min-content-overflow-001` | responsive layout bug | `AAR-033-rustal-console` |
| `BF-scorchkit-sse-cursor-retention-loop-001` | event continuity bug | `AAR-033-rustal-console` |
| `BF-scorchkit-sse-chunk-frame-bound-conflation-001` | resource-bound bug | `AAR-033-rustal-console` |
| `BF-scorchkit-loopback-bearer-ambient-proxy-001` | credential-boundary bug | `AAR-033-rustal-console` |
| `BF-scorchkit-untrusted-css-class-token-001` | presentation-integrity bug | `AAR-033-rustal-console` |
| `BF-scorchkit-local-upstream-error-erasure-001` | error-semantics bug | `AAR-033-rustal-console` |
| `BF-scorchkit-nested-app-generated-scan-scope-001` | gate-scope failure | `AAR-033-rustal-console` |
| `BF-scorchkit-object-version-overwrite-001` | crash-consistency bug | `AAR-034-team-suite` |
| `BF-scorchkit-cell-service-state-split-001` | process-isolation bug | `AAR-034-team-suite` |
| `BF-scorchkit-resolved-secret-alias-001` | credential-isolation bug | `AAR-034-team-suite` |
| `BF-scorchkit-mutation-coordinate-misread-001` | mutation test gap | `AAR-034-team-suite` |
| `BF-scorchkit-validation-root-fixture-leak-001` | validation harness failure | `AAR-034-team-suite` |
| `BF-scorchkit-sibling-database-env-leak-001` | validation environment failure | `AAR-034-team-suite` |
| `BF-scorchkit-reviewed-approval-subject-drift-001` | approval-integrity bug | `AAR-035-extension-catalog` |
| `BF-scorchkit-lifecycle-writer-split-001` | crash/concurrency bug | `AAR-035-extension-catalog` |
| `BF-scorchkit-catalog-sequence-equivocation-001` | replay-integrity bug | `AAR-035-extension-catalog` |
| `BF-scorchkit-dangling-catalog-offline-bypass-001` | filesystem-boundary bug | `AAR-035-extension-catalog` |
| `BF-scorchkit-lifecycle-pointer-without-history-001` | durable-integrity bug | `AAR-035-extension-catalog` |
| `BF-scorchkit-platform-cfg-mutation-blindspot-001` | mutation test gap | `AAR-035-extension-catalog` |
| `BF-scorchkit-gate-advisory-clock-drift-001` | Verify RustSec cache freshness independently of an offline worker’s transport error. Record the gate result and offline findings separately. A release check in a loopback-only worker needs both the RustSec snapshot and verified registry metadata for withdrawal checks. | `AAR-036-artex-exploration` |
| `BF-scorchkit-empty-outcomes-001` | A report can claim success despite missing or failed modules. Compare runtime events, typed outcomes and reopened status. | `AAR-036-artex-exploration` |
| `BF-scorchkit-macos-temp-alias-test-drift-001` | validation environment failure | `AAR-036-artex-exploration` |
| `PR-scorchkit-exploration-requirements-never-grants-001` | Exploration requirements never authorize or execute work; dispatch must reauthorize every target, capability, and effect. | `AAR-036-artex-exploration` |
| `PR-scorchkit-explicit-negative-coverage-001` | Negative coverage requires exact scanner-proof work; absent findings and analysis cannot synthesize assurance. Bound the canonical coverage key after Unicode case conversion. Retain every declared key across review revisions. | `AAR-036-artex-exploration` |
| `PR-scorchkit-canonical-delivery-temp-roots-001` | Use canonical temporary and Cargo build roots for exact-path validation on macOS delivery hosts. | `AAR-036-artex-exploration` |
| `PR-scorchkit-timestamp-replay-parity-001` | Compare v1 timestamp acceptance and serialized output across implementations, verify both PostgreSQL protocols under a non-UTC offset and capture the old writer’s binary output on either side of the database epoch and replay those values after removing it, check that only SQL NULL maps to an absent date, verify suppression cutoffs at full precision, then decrypt a fixed v1 object to check authenticated bytes. Pin historical record IDs independently of JSON and database equality. Check the earlier of two deadlines that share an indexed microsecond. For cached manifests, compare the old byte digest and the age at which the reader reports stale. Restore ordered histories using their recorded sequence and verify each child. Compare signed elapsed intervals in both directions for report clocks. Compare strict import acceptance separately from archive decoding and check each side of a signed validity boundary. Replay old webhook documents and their audit events as a pair, then compare retry and lease queries at adjacent database microseconds. Capture committed job revisions with the old binary and check each audit link after loading them with the new one. Compare calendar replacements at fractional instants and check which persisted expressions gain or lose a next date. | `AAR-036-artex-exploration` |
| `PR-scorchkit-review-evidence-ownership-001` | Bind a review to the exact observation and authenticated scope when evidence digests repeat across scans or projects. Check every producer edge against the recorded producer and preserve the owning goal's objective across revisions. | `AAR-036-artex-exploration` |
| `PR-scorchkit-reopen-new-citation-001` | Require one previously uncited proof record when reopening a question, including on restore. | `AAR-036-artex-exploration` |
| `PR-scorchkit-review-document-fidelity-001` | Compare the original JSON value with canonical serialization and independently check the stored schema and digest. Check original bytes for repeated names before JSONB conversion. A typed decoder can erase field-presence changes. Encrypted report transport uses a separate byte digest that can recur after expiry and cleanup. Exercise revisions from downloaded bytes and verify both versions by their own IDs. | `AAR-036-artex-exploration` |
| `PR-scorchkit-review-normalized-redaction-001` | Check redaction on the text and risk labels as stored. Whitespace folding and Unicode lowercasing can expose credential assignments. Restore the saved bytes to check that redaction is stable. | `AAR-036-artex-exploration` |
| `PR-scorchkit-managed-criterion-001` | Bind proof to a machine-checkable result and keep the request and assessment separate. An inventory count cannot establish a broader security claim. | `AAR-037-managed-review` |
| `PR-scorchkit-review-retry-001` | Deduplicate a canonical edit by its actor and accepted parent inside the bound run, independently of transport request IDs. A lost reply may be retried after another accepted edit. A retry must return the original committed revision. | `AAR-037-managed-review` |
| `BF-scorchkit-timeline-wrap-001` | Long identifiers squeezed the timeline number onto two lines. A real Chromium render of the local sample exposed a layout defect that a horizontal overflow check missed. | `AAR-037-managed-review` |
| `PR-scorchkit-inventory-path-identity-001` | Count installation paths separately from root and workspace definitions. Reject duplicate keys during decoding. A normal map can erase duplicate paths before the inventory reader sees them. | `AAR-038-isolated-inventory` |
| `PR-scorchkit-isolated-client-proof-001` | Exercise a real authorized read and a denied action inside the final client root with the deployed syscall filters. A service can start while its storage reads fail or its private runtime remains writable. | `AAR-038-isolated-inventory` |
| `BF-scorchkit-protected-reader-profile-001` | The initial broker profile prevented the protected object read. On the tested Linux host, the generic set-ID restriction denied openat2. Preserve the no-follow read and confine permissions and executable paths separately. | `AAR-038-isolated-inventory` |
