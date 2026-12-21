# Recovery

Use `scorchkit-project status` to refresh a cached observation. If the
engine is unavailable, check your local Docker context and run
`scorchkit-project up`. Keep the complete kit together. If the project
was moved, preserve the original folder and identity before proceeding.
Do not remove volumes or copy a private project identity to a new folder.
Preserve the private `.scorchkit/storage.json` binding with `.local/`. If
either is missing or the volume changed, return to the original Docker
context and recover the original files or restore into a fresh project.

If a required image is missing, use the matching installed release.
Check the Linux platform in `scorchkit.lock` against your local Docker
engine. Run the release installer once per user. Neither project creation
nor report compilation requires a host Rust installation. Keep the same
architecture when updating an existing database volume.

Export the observation history to a new file in a private existing directory.

```sh
scorchkit-project backup .local/records.json
```

Retain the printed SHA-256 separately. Copy the snapshot to a secure
backup location. In a different, newly created empty project, run
`scorchkit-project up` and `scorchkit-project restore /absolute/path/records.json --sha256 DIGEST`.
Compare `history` with the source and retain the source until verification.
A digest proves consistency with the supplied value. Verify the backup's
origin separately. Back up input files and any private handoffs separately.
The snapshot contains observation metadata only. It is not a database
dump or a substitute for historical VM evidence.
