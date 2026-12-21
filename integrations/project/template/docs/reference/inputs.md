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
