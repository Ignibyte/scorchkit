---
title: INTAKE-blue-capabilities
status: promoted
created: 2026-12-21
ticket: TICKET-095
pipeline_spec: docs/planning/pipeline/completed/blue-capabilities.spec.md
---

# Show which defensive checks are callable in this project

**B02** · [Blue Team roadmap](INTAKE-blue-team-review.md#delivery-order) · Platform maintainer

Depends on [B01](../tickets/closed/TICKET-094-blue-footprint.md).

## Problem or opportunity

A manager sees a reader in core or a utility in Kali and assumes it can run. Present a capability report for the current project, worker and client before assigning work.

## Proposed outcome

Expose a read-only catalog tied to the project and session. List tool identity, accepted formats, required inputs, whether a provider is required, allowed operation, last verified run and exact reason for any gap. Separate packaged, registered, advertised, allowed and successfully exercised states. Record the worker image and policy revision. Treat context changes as a reason to refresh.

Reuse or review [defense.py](../../../integrations/defense/defense.py) · [readiness.rs](../../../src/cli/readiness.rs) · [host-readiness.md](../../../docs/architecture/host-readiness.md).

## Candidate EARS requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a session starts, ScorchKit shall show exactly the project operations actually advertised. | Compare discovery with and without a bound report against the observed three and two legacy tools. |
| REQ-002 | When an operation lacks its worker, permission or input, ScorchKit shall identify the missing prerequisite. | Independently remove the image, the input and the grant. Confirm none is reported as a clean check. |
| REQ-003 | When a utility is installed but has no registered operation, ScorchKit shall exclude it from the callable list. | Use the recorded sqv and dpkg-query baseline and a Mac-only tool. |
| REQ-004 | When the image or session changes, ScorchKit shall invalidate the old readiness result. | Change the pinned ID or session, then demonstrate that a stale success cannot authorize a new operation. |

## Scope notes

No arbitrary command or path arguments. No host PATH lookup or remote installation from a tool call.

Follow the [shared acceptance rules](INTAKE-blue-team-review.md#acceptance-for-every-ticket). Next in the proposed sequence is [B03](../tickets/closed/TICKET-096-blue-worker.md).

## Verified inventory

**21 December 2026 on the installed Mac** · Source base `75a9c15` plus the local 093 worktree. Results describe one local ARM64 image. Nothing was installed, submitted to a reviewer or published in this inventory.

| Question | Result | How to interpret it |
|---|---|---|
| Which image actually ran? | Linux ARM64, Kali GNU/Linux Rolling, UID and GID 65534, 213,400,008 bytes reported by Docker | The [recipe](../../../integrations/defense/Dockerfile) pins `kalilinux/kali-last-release`. The OS label and the Docker base tag answer different questions. |
| What shipped inside it? | 80 installed packages, one file in `/usr/local/bin` named `scorchkit-defense` | Package records include libraries, data and operating system infrastructure. |
| What is callable from the local defense project? | `inventory_scan`, `inventory_review`, `report_verify` | All three succeeded via Codex CLI 0.179.0 in an isolated home with no model turn. Without a reference report the server lists the first two only. |
| What can the checker read? | Cargo.lock 1–4, npm lock 2–3, CycloneDX JSON 1.3–1.7 and SPDX JSON 2.2–2.3 | A count, version declarations and fingerprint declarations. See [counting rules](../../../integrations/project/template/docs/reference/inputs.md). Schema conformance, build authenticity and release approval are separate questions. |
| What runs where? | Kali counts in Rust. The host starts the worker, checks the input digest and citation, summarizes omissions and compares the saved bytes. | Three actions reuse the same worker. The measurement has a 1 MiB input ceiling, a 16 KiB output ceiling and a 20-second Docker client deadline. |
| What is available in core? | [Registry test](../../../tests/module_census.rs) covers 22 code entries and 89 combined web and reconnaissance entries. [Core MCP](../../architecture/mcp.md#tools) documents 22 general operations and a separate managed session with two. | Counts describe different layers with overlap. General MCP retired launch operations. No assumption that core entries or Mac commands are present in this image. |
| What persists? | The [project kit](../../../integrations/project/template/docs/architecture.md) retains observations in its isolated database. The local checker works on an input snapshot and optional saved file. | The kit records up to 512 inventory observations. The installed standalone checker does not connect its results to that project automatically. |
| What about Daybreak? | Defense Factory reported workspace access and GitHub connectivity. The account advisory returned `not_granted` with no programs. | A live Blue manager remains unverified. Recheck at use time. [Program access](https://developers.openai.com/api/docs/guides/daybreak) differs by context. |

### Utilities already present

I exercised the following eight utilities directly in disposable instances of the same image. These were operator inventory checks outside MCP. The processes had no network, no host mounts, a read-only root, no added privileges, a nonroot user and CPU, memory and process limits. No installed launcher or image was changed.

| Utility | Observed behavior | Recommended use |
|---|---|---|
| `dpkg-query` | Listed 80 packages, matching the count of installed records in the package database. | B03 can record the worker's package list. Keep its identity separate from the application's bill of materials. |
| `sha256sum` | Matched an independent digest of the same sample bytes. | Independent build or acceptance cross-check. Keep existing Rust citations. |
| `sqv` | Accepted the signed Kali release index using the image's distribution keyring and rejected a modified copy. | B08 for applicable signed metadata. The Kali keyring authenticates Kali metadata only. |
| `diff`, `cmp` | Detected a changed stream. The equal-stream comparison succeeded. | Independent fixture comparisons for B07 and B15. Avoid forwarding raw differences. |
| `sort`, `uniq`, `wc` | Counted two synthetic lines and reduced a duplicate set to the expected records. | Acceptance cross-checks on already sanitized values. Keep normalization typed in core. |

Additional installed commands observed in the image include `sha512sum`, `b2sum`, `cksum`, `comm`, `join`, `cut`, `head`, `tail`, `mawk`, `grep`, `sed`, `tar` and `gzip`. No proposed agent has a shell. An installed file alone supplies neither an adapter nor a grant.

The development Mac had jq, Python, OpenSSL, ShellCheck, Taplo, Clippy, cargo-deny, cargo-machete, rustfmt, typos, Semgrep, Gitleaks and cargo-audit on PATH. This was a name check only. The Kali worker lacked those commands in its standard binary directories. In particular, the OpenSSL runtime library in the image does not install the `openssl` program. The Mac command `scorchkit` still resolves to an earlier inventory launcher. Keep it distinct from `scorchkit-project`, the core CLI and `scorchkit-defense`.

### Expansion decisions

Use the smallest pinned utility set that contributes distinct evidence. A library inside an adapter does not need its own agent. All additions below are proposed. No new package was installed or qualified for release.

| Candidate | Decision and first test | Where it belongs |
|---|---|---|
| [Syft](https://github.com/anchore/syft) | Prioritize a local software bill of materials from a supplied artifact. Compare two builds, disable all fetches, and fail explicitly on an unsupported input. | B07, BUILD |
| [SPDX tools](https://github.com/spdx/tools-python), `python3-jsonschema`, `python3-cyclonedx-lib` | Compare document validation with existing pinned schemas, including malformed and unsupported versions. Prefer a single validator per supported profile. | B07, BUILD |
| [Cosign](https://docs.sigstore.dev/cosign/verifying/verify/), [sqv](https://manpages.debian.org/unstable/sqv/sqv.1.en.html) | Verify saved release material under independently selected trust roots, only when the signature format matches. Preserve existing release and control verification. | B08, BUILD |
| [REUSE](https://reuse.readthedocs.io/en/stable/man/reuse-lint.html) | Evaluate license declaration coverage on approved offline inputs. Keep unsupported forms and missing fields explicit. | B08, BUILD |
| [jq](https://jqlang.org/manual/), `yq`, `yamllint` | Use for fixture checks or fixed projections if needed. Retain strict input parsing before any transformation. The indexed yq package is the jq wrapper. | B09–B10, engineering support |
| [OpenSSL X.509](https://docs.openssl.org/3.5/man1/openssl-x509/) | Read stored public certificate dates and compare to an approved renewal window. Evaluate a library first if it reduces packaging cost. | B11, CONFIG |
| `python3-defusedxml` | Consider only for an approved saved test-report format. Version one can use the existing structured control input. | B12, conditional |
| [OPA](https://www.openpolicyagent.org/docs), [Conftest](https://www.conftest.dev/), [CycloneDX CLI](https://github.com/CycloneDX/cyclonedx-cli) | Defer separate distribution until a gap in built-in policy comparisons or SBOM handling justifies new dependencies. | Revisit at B07 or B10 with a measured gap |
| Developer linters, build helpers and archive tools | Keep in build and fixture environments unless a ticket identifies a distinct benefit. Avoid a general-purpose utility interface. | Engineering and CI |

### Signed package index check

The host retrieved public [Kali snapshot metadata](https://kali.download/kali/dists/kali-last-snapshot/) over HTTPS. The installed image verified the clear-signed InRelease using its existing Kali archive keyring. A changed origin failed verification. Both compressed main package indexes matched the authenticated sizes and SHA-256 values before parsing. No package payloads were retrieved. This is a point-in-time availability check for 51 selected binary package names. It does not certify dependency resolution, platform behavior or compatibility with the exact installed image.

| Record | Value |
|---|---|
| Installed image ID | `sha256:afa28640dbf97f4e3a1933555b26b5011b51ed1c10ad0b14ec85f4e6b515ce74` |
| Installed worker SHA-256 | `666d727a9b8a5d10511a9acef2a295551623f5bf5b774ac6a8c9e67e13f691c9` |
| Image package database SHA-256 | `a9d3b937b2e1ed287381a61f9b5969a1e46f3ab0fc688fc70cba665f78aa3fa0` |
| InRelease date | Thu, 17 Dec 2026 04:03:06 UTC |
| InRelease SHA-256 | `edfe6a54833034cf1f78944183ca7ea678b60ea1f2e933e2f38385ce193f345f` |
| [ARM64 main Packages.gz](https://kali.download/kali/dists/kali-last-snapshot/main/binary-arm64/), 21,895,458 bytes | `30b198867b08da886d514284747e64d89b2fd2a90c220f0a702453e8794cad0a` |
| [AMD64 main Packages.gz](https://kali.download/kali/dists/kali-last-snapshot/main/binary-amd64/), 22,019,439 bytes | `2486e56fe8c48bed7e8ef6e0ad05ec30a21e95793e33c82cafc585c91ed52d33` |

**38 names matched both indexes.** Of those, 5 also occur in the installed package database. The other 33 matches are candidates or supporting dependencies. Each build must refresh the authenticated indexes, resolve exact dependencies, review licenses and pin its resulting image.

<details>
<summary>All 38 package matches and versions</summary>

| Binary package | ARM64 index | AMD64 index | In installed image |
|---|---|---|---|
| bzip2 | 1.0.8-6+b2 | 1.0.8-6+b2 | No |
| ca-certificates | 20261130 | 20261130 | No |
| cargo-machete | 0.10.1-1 | 0.10.1-1 | No |
| coreutils | 9.12-0.3 | 9.12-0.3 | Yes |
| cosign | 3.1.1-3 | 3.1.1-3 | No |
| diffutils | 1:3.12-1+b1 | 1:3.12-1 | Yes |
| dpkg | 1.23.12+kali1 | 1.23.12+kali1 | Yes |
| file | 1:5.47-4 | 1:5.47-4 | No |
| gzip | 1.14-1 | 1.14-1 | Yes |
| jq | 1.8.2-1 | 1.8.2-1 | No |
| jsonlint | 1.12.2-1 | 1.12.2-1 | No |
| libxml2-utils | 2.15.4+dfsg-1+b1 | 2.15.4+dfsg-1+b1 | No |
| moreutils | 0.70-1 | 0.70-1 | No |
| openssl | 3.6.5-2 | 3.6.5-2 | No |
| python3 | 3.14.8-1 | 3.14.8-1 | No |
| python3-cryptography | 49.0.0-2 | 49.0.0-2 | No |
| python3-cyclonedx-lib | 11.12.0-1 | 11.12.0-1 | No |
| python3-defusedxml | 0.7.1-3 | 0.7.1-3 | No |
| python3-jsonschema | 4.26.0-3 | 4.26.0-3 | No |
| python3-jsonschema-specifications | 2025.9.1-1 | 2025.9.1-1 | No |
| python3-lxml | 6.1.3-1.1 | 6.1.3-1.1 | No |
| python3-pytest | 9.1.1-1 | 9.1.1-1 | No |
| python3-spdx-tools | 0.8.5-1 | 0.8.5-1 | No |
| python3-tomlkit | 0.13.3-3 | 0.13.3-3 | No |
| python3-yaml | 6.0.3-1+b2 | 6.0.3-1+b2 | No |
| reuse | 6.3.0-1 | 6.3.0-1 | No |
| ripgrep | 15.2.0-1 | 15.2.0-1 | No |
| rustfmt | 1.99.1+dfsg1-1 | 1.99.1+dfsg1-1 | No |
| shellcheck | 0.11.0-2+b1 | 0.11.0-2+b1 | No |
| sqlite3 | 3.54.1-2 | 3.54.1-2 | No |
| sqv | 1.5.0-1 | 1.5.0-1 | Yes |
| syft | 1.57.2+ds-0kali1 | 1.57.2+ds-0kali1 | No |
| unzip | 6.0-32 | 6.0-32 | No |
| xmlstarlet | 1.6.1-5+b1 | 1.6.1-5 | No |
| xz-utils | 5.8.4-1 | 5.8.4-1 | No |
| yamllint | 1.38.0-1 | 1.38.0-1 | No |
| yq | 4.4.5-1 | 4.4.5-1 | No |
| zstd | 1.5.7+dfsg-4 | 1.5.7+dfsg-4 | No |

</details>

**13 exact names absent from both main indexes** — `actionlint`, `cargo-deny`, `check-jsonschema`, `conftest`, `cyclonedx-bom`, `cyclonedx-cli`, `golang-github-anchore-syft`, `hadolint`, `opa`, `open-policy-agent`, `python3-reuse`, `spdx-tools`, `taplo`. Alternate package names or upstream distribution may exist. For instance, `python3-spdx-tools` matched even though `spdx-tools` did not.

<details>
<summary>All 80 installed package records on ARM64</summary>

| Package | Version |
|---|---|
| apt | 3.3.6+kali1 |
| apt-utils | 3.3.6+kali1 |
| base-files | 1:2026.4.0 |
| base-passwd | 3.6.8+b1 |
| bash | 5.3-4+b1 |
| bsdutils | 1:2.42.4-1 |
| coreutils | 9.12-0.3 |
| dash | 0.5.12-13 |
| debconf | 1.5.92 |
| debian-archive-keyring | 2025.1 |
| debianutils | 5.24 |
| diffutils | 1:3.12-1+b1 |
| dpkg | 1.23.12+kali1 |
| findutils | 4.11.0-3 |
| gcc-16-base | 16.2.0-5 |
| grep | 3.12-1+b1 |
| gzip | 1.14-1 |
| hostname | 3.25+b1 |
| init-system-helpers | 1.69+nmu3+kali1 |
| kali-archive-keyring | 2025.3 |
| kali-defaults | 2026.4.2 |
| libacl1 | 2.4.0-1 |
| libapt-pkg7.0 | 3.3.6+kali1 |
| libattr1 | 1:2.6.0-1 |
| libaudit-common | 1:4.2.1-1.3 |
| libaudit1 | 1:4.2.1-1.3 |
| libblkid1 | 2.42.4-1 |
| libbsd0 | 0.12.2-3 |
| libbz2-1.0 | 1.0.8-6+b2 |
| libc-bin | 2.43-8 |
| libc-gconv-modules-extra | 2.43-8 |
| libc6 | 2.43-8 |
| libcap-ng0 | 0.9.6-1+b1 |
| libcap2 | 1:2.78-1+b2 |
| libcrypt1 | 1:4.5.2+20251210-1 |
| libdb5.3t64 | 5.3.28+dfsg2-12 |
| libdebconfclient0 | 0.283 |
| libgcc-s1 | 16.2.0-5 |
| libgmp10 | 2:6.3.0+dfsg-5+b2 |
| libhogweed6t64 | 3.10.2-1+b1 |
| liblz4-1 | 1.10.0-10 |
| liblzma5 | 5.8.4-1 |
| libmd0 | 1.3.0-1 |
| libmount1 | 2.42.4-1 |
| libnettle8t64 | 3.10.2-1+b1 |
| libpam-modules | 1.7.0-8 |
| libpam-modules-bin | 1.7.0-8 |
| libpam-runtime | 1.7.0-8 |
| libpam0g | 1.7.0-8 |
| libpcre2-8-0 | 10.49-1 |
| libseccomp2 | 2.6.2-2 |
| libselinux1 | 3.11-2.1+b1 |
| libsemanage-common | 3.11-1 |
| libsemanage2 | 3.11-1+b2 |
| libsepol2 | 3.11-1 |
| libsmartcols1 | 2.42.4-1 |
| libssl3t64 | 3.6.5-2 |
| libstdc++6 | 16.2.0-5 |
| libsystemd0 | 262.2-1 |
| libtinfo6 | 6.6+20260608-2 |
| libudev1 | 262.2-1 |
| libuuid1 | 2.42.4-1 |
| libxxhash0 | 0.8.3-2+b2 |
| libzstd1 | 1.5.7+dfsg-4 |
| login | 1:4.16.0-2+really2.42.4-1 |
| login.defs | 1:4.20.4-1 |
| mawk | 1.3.4.20260302-2 |
| mount | 2.42.4-1 |
| ncurses-base | 6.6+20260608-2 |
| ncurses-bin | 6.6+20260608-2 |
| openssl-provider-legacy | 3.6.5-2 |
| passwd | 1:4.20.4-1 |
| perl-base | 5.44.0-3 |
| sed | 4.9-3 |
| sqv | 1.5.0-1 |
| sysvinit-utils | 3.18-2 |
| tar | 1.35+dfsg-7 |
| tzdata | 2026f-1 |
| util-linux | 2.42.4-1 |
| zlib1g | 1:1.3.dfsg+really1.3.2-4 |

</details>

### Repeating the baseline

1. Match the local launcher's pinned image ID to Docker's image record. Inspect a disposable, unstarted container's installed package records, standard binary directories and worker digest. Remove the disposable container. Keep the original image.
2. In the trusted checkout, use the [defense acceptance procedure](../../../integrations/defense/README.md#build-and-install-locally) on the verified local ID. The two public scripts passed on this machine. They exercise four formats, output preservation, mismatch handling, real MCP discovery and three successful calls in an isolated Codex profile.
3. The project fixture reproduced citation `e762b537b7eb` with two incomplete entries. The repository lockfile measurement reproduced `9c4bcfdc6d55` with 606 package records, 606 versions and 589 fingerprint declarations. These results describe the pinned inputs only.
4. Recheck the signed metadata and exact names for both platforms at packaging time. The [Kali snapshot directory](https://kali.download/kali/dists/kali-last-snapshot/) changes over time. An availability result cannot replace a test in the intended image.
