#!/usr/bin/env bash
# Keep CI-only compilers and backup clients independent of whichever binaries a runner inherited.
set -euo pipefail

case "${1:-}" in
    machete)
        rustup toolchain install 1.100.0 --profile minimal --no-self-update
        cargo +1.100.0 install cargo-machete --version 0.10.1 --locked
        test "$(cargo-machete --version)" = "0.10.1"
        rustc --version | grep -E '^rustc 1\.96\.0 '
        ;;
    postgres)
        : "${GITHUB_PATH:?expected GitHub Actions PATH file}"
        sudo apt-get update
        sudo apt-get install -y --no-install-recommends postgresql-client-16
        client=/usr/lib/postgresql/16/bin
        for tool in pg_dump pg_restore psql; do
            "$client/$tool" --version | grep -E "^$tool \(PostgreSQL\) 16\."
        done
        printf '%s\n' "$client" >> "$GITHUB_PATH"
        ;;
    *)
        echo 'usage: bash bin/ci-tools.sh machete|postgres' >&2
        exit 2
        ;;
esac
