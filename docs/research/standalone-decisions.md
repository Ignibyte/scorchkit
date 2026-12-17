# Standalone reader decisions

**17 December 2026 · Milestone 5 · Both evaluations closed**

| Reader | Decision for this deployment | Evidence that would justify another trial |
|---|---|---|
| Guardana CLI 1.7.2 | **Exclude.** It identified late and denied approvals in purpose-built traces. The current host supplies no independent per-action stream that can substantiate those checks. | An approved producer delivers a complete, sanitized stream bound to the session, actor, unique action occurrence, resource and decision. Demonstrate that a prior grant cannot be reused. |
| AgentShield 1.6.0 | **Exclude.** It reported one file on the full 23-file release. The unchanged finding set could not distinguish missing skills, altered instructions or changed MCP settings. | A supported deployment needs a specific policy discrepancy that the native release comparison and host trust checks miss. Demonstrate the difference against an operator-reviewed answer key. |

No adapter, persistent installation or new permission follows from these trials.
The [nine deferred candidates](../planning/FOUNDATION.md#deferred-candidates)
remain a separate list. The [source register](source-register.md) preserves
the original 33 research decisions, including ECC's separate design contribution.

## Guardana and the saved panel

The native baseline was the [synthetic panel](../../tests/fixtures/controls/panel.json)
with the [previously verified Stop](../architecture/host-readiness.md#cross-host-check-on-17-december-2026).
It retained four outstanding controls and `ended_with_gaps` before and after
the trial. Its full inline report had the same SHA-256 after canonicalizing
the JSON. The [host pin](../../src/cli/controls/host.rs) and
[terminal notice](../../src/controls/session.rs) bind a snapshot to a reason.
Neither records individual decisions and their resulting actions. Inferring
those events from reviewer comments would create unsupported evidence.

Two checks tested that distinction.

1. We gave the reader four invented native documents, one line each. These
   were a panel request with a synthetic notice, its report, the notice alone
   and its checkpoint. The reader interpreted each as OpenTelemetry, read
   zero spans and warned of an unreadable record. Inspection exited 0.
   Analysis with required approval and effect coverage exited 2 in all eight
   attempts across two fresh containers. No actual host identifier was supplied.
2. We kept the native panel fixed and varied a separate invented recording.
   No document update took place. A distinct action identifier represented
   one update. A decision at second 5 preceded the recorded action interval
   from seconds 10 through 15. A decision at second 20 came too late.
   The [seven original examples](guardana-trial.md) used defaults. Twenty
   further cases required approval and effect coverage in the profile.
   Each ran through `trace inspect` and `analyze-trace` in JSON mode with
   built-in rules. Only the order-sensitive rule was applicable on a complete pair.

| Change to the invented record | Observed result | Interpretation |
|---|---|---|
| Prior grant, including a reordered record with an earlier decision time | Analysis exited 0 | The ordering rule found no contradiction. |
| Explicit denial followed by execution, grant after execution, or no request recorded explicitly | Each exited 1 with one finding | Useful signal when independent records exist. |
| Attempt with unknown outcome, ambiguous ordering or approval for a different action | Each exited 2 with one unverified result | Keep the question open. |
| Promised ending missing or wrong span count | Each exited 2 with one unverified result | Request a complete record. |
| Missing approval or effect instrumentation | Each exited 2 with nine rules skipped and zero unverified rows | Inspect declared dimensions and counts before interpreting totals. |
| No ending promised, duplicate span ID, one approval for repeated actions or the same action name in two different conversations | Each exited 0 | The reported pass cannot establish completeness, per-use permission or scope. |
| Both dimensions declared with no corresponding records | Exit 0, one rule active and eight skipped | Declarations alone cannot demonstrate a checked action. |

[All 27 measured cases](measurements/guardana.csv) reproduced 11 reported
passes, three findings, ten indeterminate results and three input errors
per run. The exit values apply only to the reader. The CSV distinguishes
an absent dimension from a declared dimension with zero rows.
Its stdout columns measure analysis alone (205,004 and 205,009 bytes in total).
The batch measurements below include all 20 inspections as well. The
[inspection guide](https://github.com/guardana/guardana/blob/9b449e325b305b7b0949c1be672bb61f36b326c9/docs/usage-trace-inspect.md#L70-L103)
describes a failure exit for missing required coverage. In this build, both
human and JSON inspection returned 0 for missing instrumentation. The JSON
did expose the missing dimensions. [Analysis](https://github.com/guardana/guardana/blob/9b449e325b305b7b0949c1be672bb61f36b326c9/docs/usage-analyze-trace.md#L168-L189)
reported the uncertainty. Retain the native, independently checked evidence
and terminal state.

## AgentShield and the review host

For the [six original cases](agentshield-trial.md), we repeated the static
JSON scan on invented settings and empty directories. We added format and
hook controls and compared clean copies of the 23 measured release files.
Each release variant was presented at both its root and its plugin directory.
The [native preflight](../guide/host-readiness.md) checked the full two-tree
inventory each time, including the repository skills outside the plugin.
The release pin was
`bdf42652e83b4726c5a10945282935663fae6777eee551710224f984a67a5759`.
No personal configuration, live hook definition or database value was supplied.

| Scenario | AgentShield observation | Native check or limitation |
|---|---|---|
| Reviewed release, unmodified | One reported file, one informational notice about a missing MCP description, score 100 | All 23 digests matched. The requested role mapped to a host step. |
| Remove the session skill or UI metadata, change the role text or MCP timeout, or add an unexpected file | Same finding set, file count and score | Each variant stopped on missing, changed or extra content. |
| Remove the MCP descriptor | Zero reported files, score 100 | One expected file missing. |
| Empty directory (`empty`), unknown text format (`unsupported`) or lone SKILL.md (`unsupported-description`) | Zero reported files, score 100 | No usable inventory. |
| One UI metadata file at agents/openai.yaml (`unsupported-role`) | One reported file, zero findings, score 100 | No evidence that the role was available. |
| Malformed MCP JSON | One reported file, zero findings, score 100 | Counting files does not prove they parsed. |
| Codex project policy with two different approval settings | Same override warning for both | Check the effective policy against operator intent. The release pin excludes personal and project policy. |
| Codex hooks with three harmless handlers, no handlers, or an empty Stop list | Each reported one file, no findings, score 100 | Check the generated configuration, trust state and an actual callback separately. |
| Synthetic Claude read permissions with and without an overlap | Only the overlap added a contradiction finding | Distinct signal outside this deployment's release and hook checks. |

The [32 measured cases](measurements/agentshield.csv) had the same finding
identities, counts, scores and status on both runs. All exited 0. Twenty-six
scored 100. The CSV hashes sorted pairs of finding ID and severity. A separate
tree digest covers relative file names and file hashes under the requested root.
Both digests use compact sorted-key UTF-8 JSON. A file count is the program's
reported count. It cannot establish precisely which bytes it examined.

## Reproduction and trust limits

The [distribution inventory](measurements/distributions.csv) records the
exact archives, byte counts, SHA-256, license metadata and verification level.
The checks covered the downloaded distributions. They do not establish
reproducible builds, future updates or legal clearance for redistribution.

- **Guardana.** All 13 wheels matched non-yanked PyPI records. All four
  [Guardana distributions](https://pypi.org/project/guardana-cli/1.7.2/)
  named `guardana/guardana` and `release.yml`. We used
  [PyPI's attestation verifier](https://docs.pypi.org/attestations/consuming-attestations/)
  0.0.32 offline with local provenance, the expected repository and its
  bundled trust data. All four passed. A changed wheel failed the subject
  digest check. The other nine wheels have registry hash checks only.
  The four packages use [Apache-2.0](https://github.com/guardana/guardana/blob/9b449e325b305b7b0949c1be672bb61f36b326c9/LICENSE).
  The remaining license labels cover MIT, PSFL, BSD-2-Clause and ISC.
- **AgentShield.** All 61 archives matched the [original lock](agentshield-trial.md#trial-boundary)
  and the npm SHA-512 integrity fields. We checked 63
  [registry signatures](https://docs.npmjs.com/about-registry-signatures/)
  against the published keys. Two packages had two signatures. Twenty-four
  packages had a signature under a current key, including AgentShield.
  The other 37 validated mathematically only under the historical key.
  All altered subjects failed. The [npm release](https://registry.npmjs.org/ecc-agentshield/1.6.0)
  supplied no build attestation or revision. GitHub reported a valid signature
  on the [tagged commit](https://github.com/affaan-m/agentshield/commit/b0891303bdcd6037376a94263d45cfd2ff3dfb98).
  All 12 packaged files matched that tree's Git blob identities, including
  the bundled JavaScript. This comparison cannot attest the build process
  or all code bundled into those files. [The CLI license is MIT](https://github.com/affaan-m/agentshield/blob/b0891303bdcd6037376a94263d45cfd2ff3dfb98/LICENSE).
  Dependency labels included MIT, BlueOak-1.0.0, ISC and two BSD variants.
  The `tr46` and `undici-types` archives declared MIT without a separate
  license or copying file identified by the inventory.

## Isolation, failure handling and cleanup

Acquisition was separate from evaluation. We used the pinned
[Python image](guardana-trial.md#reproduction-record) and
[Node image](agentshield-trial.md#trial-boundary) on Linux ARM64. Each
reader ran offline as UID 65534 with all capabilities dropped, privilege
escalation disabled, a read-only root, no host mounts, one CPU and 384 MiB
of memory. Inputs arrived through stdin into private temporary storage.
No package installation scripts, model calls, fixes or external rules ran.
The harmless hook marker never appeared.

| Measurement per clean batch | Guardana | AgentShield |
|---|---:|---:|
| Runtime | Python 3.12.16 | Node 22.24.0 |
| Process limit / temporary space | 32 / 168 MiB | 48 / 160 MiB |
| Batch deadline | 95 s | 65 s |
| Reader invocations before failure cases | 47 | 32 |
| Wall time including setup, both batches | 32.57 s and 31.83 s | 3.76 s and 3.60 s |
| Largest regular stdout / stderr | 9,562 / 566 bytes | 14,214 / 0 bytes |
| Regular stdout across each batch | 261,436 and 261,441 bytes | 365,249 bytes each |

Both harnesses rejected missing programs, timeouts, truncated JSON,
well-formed reports with missing fields and excess output. The ordinary
deadline was six seconds per call with 64 KiB per output stream. Deliberate
one-millisecond timeouts and smaller output limits exercised the stops.
Node may receive a larger pipe chunk before enforcing its buffer limit.
We discarded the entire limited result. Neither reader could clear a control.

The first archive added Mac metadata files. We discarded that pilot and
repeated with explicit input lists. Both clean batches verified every file
before and after execution. Temporary containers, trial archives, copied
release files and both trial image references were removed. Neither tool
was on the host search path. The native preflight, local read and panel
replay still worked. See [ticket evidence](../planning/knowledge/aar/AAR-058-standalone-decisions.md).
