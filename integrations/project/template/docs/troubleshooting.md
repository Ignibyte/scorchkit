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

The [release footprint](reference/inputs.md#private-release-footprint)
stays on the original records volume. The inventory backup excludes release
snapshots, local measurement receipts and pending approvals. Restore only
into an empty project. Retain the original volume and project files through
any upgrade. Rolling back to 1.2 hides the footprint. Reapply the matching
candidate to the same project and volume to read the previous snapshots.

## Local candidate recovery

Keep the previous complete kit and an independent backup of the original
private project and stopped records volume. Inventory exports alone cannot
restore assigned reviews. Use the target kit's `preflight` on the stopped
project before `upgrade`. Keep its original platform. An interrupted file
transition requires retrying the same command with the same target kit.
Preserve a conflicting managed file and the original lock. A failed
database migration rolls back its transaction. Resolve storage problems
and repeat `up`. Never replace the private identity or operator key to
work around a missing volume or a failed comparison.
