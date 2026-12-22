# Project lifecycle

The OMP adapter lives in `.omp/extensions/scorchkit.ts`. It displays the
last local observation when a session opens and labels the cached
summary when a new turn starts. Each turn reads the current project
cache. The host launcher audits requests. The Rust runtime enforces managed
decisions. This hook cannot verify a live service, grant access or prove
that the worker ran. A child response has no write access through
this adapter.
