# Local inventory inputs

Run `scorchkit-project observe --format FORMAT FILE`. Choose an existing
regular file up to 1 MiB. Symbolic links are refused. There is no URL input.

| Format | Count |
|---|---|
| `cargo_lock` | Package entries in Cargo.lock versions 1 through 4 |
| `npm_lock` | Installation paths in npm lockfiles 2 and 3 |
| `cyclone_dx` | Top-level components in CycloneDX JSON 1.3 through 1.7 |
| `spdx` | Package records with distinct identifiers in SPDX JSON 2.2 or 2.3 |

You can add `--source` and `--build` with full lowercase Git commit IDs.
These are operator assertions. Only the input digest and count determine
the inventory citation. A supplied build revision never authenticates a
build. Use `scorchkit-project history` to view every stored observation.
A project accepts up to 512 observations. Repeated imports are distinct.

## Private release footprint

The local 1.3 candidate can remember which components, builds and deployments
you mean. Use short, nonsensitive identifiers. Run the commands from the
project root. The first read returns the existing project ID and an
`unknown` footprint, even when the project already has inventory records.

```sh
scorchkit-project footprint show
scorchkit-project history
```

Save a file like this as `.local/release.json`. Replace the example project
ID with the one you just read. Use your actual source revision or omit it.

```json
{
  "schema": "scorchkit.footprint/v1",
  "project": "00000000000000000000000000000001",
  "release": "winter-1",
  "policy": "rules-1",
  "components": [
    {"id": "api", "source": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
    {"id": "web"}
  ],
  "build": {"id": "build-7", "components": ["api", "web"]},
  "deployment": {"id": "east-1", "environment": "staging", "build": "build-7"}
}
```

Preview the proposed changes and inspect the links. Apply only if you
agree, using the exact `approval` value returned by preview. The example
uses `initial` for a project without an accepted declaration.

```sh
scorchkit-project footprint preview .local/release.json --parent initial --text
scorchkit-project footprint apply .local/release.json --parent initial --approval APPROVAL
scorchkit-project footprint show --text
```

Save the accepted `identity`. To record a redeployment, change the deployment
ID, use the previous identity in place of `initial` on both commands and
obtain a fresh preview. Each approval lasts five minutes and covers the
exact file bytes, including whitespace. If interrupted, read the current
state before continuing. Repeating a successful apply with identical
arguments and bytes returns its original receipt, even after another
revision. A competing update requires another preview against the new head.

```sh
scorchkit-project footprint show --at EARLIER_ID
scorchkit-project footprint show --since EARLIER_ID
```

Without `--text` the output is JSON. The history lists accepted identities
in order. Use `--at` to choose a snapshot and `--since` to compare it to an
earlier one. The default comparison is with the parent. Field changes use
sorted component lists. The input digest still reflects the original bytes.

### Declaration rules

- Supply a regular local JSON file of at most 16 KiB. Use exactly the
  schema, project, release, policy and one to 32 unique components. Optional
  objects are `build`, `deployment` and `inventory`. Leave unknown links
  absent. Duplicate keys, unknown fields and references to absent components
  or builds are rejected.
- Labels use one to 64 lowercase ASCII letters or digits with single
  internal dots or hyphens. Source IDs are 40 or 64 lowercase hexadecimal
  digits. The build lists its component IDs. The deployment may name an
  environment and the declared build. Membership and reported commits remain
  declarations. An omitted relationship stays unknown.
- To compare a retained inventory add an `inventory` object. Its `position`
  is the one-based position in this project's `history`. Copy the exact
  `citation` from that row and set `sha256` to the expected input digest.
  Both digests use 64 lowercase hexadecimal digits. Optionally set `build`
  to the declared build ID. A differing digest is conflicting. A matching
  digest is corroborated only for an observation measured by this project
  with a local measurement record. Imported and older records lack that
  record and remain declared. Use `observe` on the original bytes for a
  new measurement. Even a match cannot authenticate the build or deployment.
- The project holds up to 128 accepted revisions and 128 pending previews.
  A preview reserves temporary space and leaves accepted history unchanged.
  Keep terminal output, declarations and the original records volume private.
  See [recovery](../troubleshooting.md) for backup limits.
