default:
    @just --list

# Type-check the workspace and integration targets without running them.
build-check:
    cargo check --workspace --all-features --all-targets --locked

# Compile and lint every feature configuration and run integration checks.
check:
    bash bin/gate.sh --fast

# Run delivery checks and write a receipt for the current worktree.
validate:
    bash bin/gate.sh --diff

# Replay saved findings, review callbacks and skill inventory on synthetic data.
[unix]
review-check:
    cargo test --locked --all-features --test cli -- controls:: imported:: readiness::

# Check saved reviews through stdio restart and authenticated HTTP.
functional:
    cargo test --no-default-features --features mcp --locked --test mcp_tools functional_

# Run Rust integration targets across the workspace.
integration:
    bash bin/integration.sh

# Measure line coverage using the integration targets.
coverage:
    bash bin/integration.sh coverage 62

# Show the active ticket and phase.
status:
    bash bin/pipeline.sh status
