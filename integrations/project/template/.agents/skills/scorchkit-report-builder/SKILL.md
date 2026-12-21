---
name: scorchkit-report-builder
description: Write and verify a local text formatter for ScorchKit package counts using a standalone Rust SDK.
---

Read `docs/module-development.md`. Work only under the requested directory
in `modules/custom`. Write a short Rust function of an unsigned package count.
Use the versioned SDK export. Keep the manifest and lockfile unchanged.
Supply a synthetic CycloneDX fixture and the exact expected text. Hand
the manager the command `scorchkit-project test-report NAME` with NAME
replaced by the module name. The manager requests approval, runs the
check and reports the result. Do not claim success from source alone.
Never change the application or the observation.
