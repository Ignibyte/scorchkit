#!/usr/bin/env bash
# Select Cargo integration targets explicitly in both normal and coverage builds.
set -euo pipefail

metadata="$(cargo metadata --locked --no-deps --format-version 1)"
names="$(jq -er '[.packages[].targets[] | select(.kind == ["test"]) | .name] | unique | if length > 0 then .[] else error("no integration targets") end' <<< "$metadata")"
targets=()
while IFS= read -r name; do
    # Native Windows jq emits CRLF. Bash read consumes only the LF.
    targets+=(--test "${name%$'\r'}")
done <<< "$names"

case "${1:-integration}" in
    integration) exec cargo test --workspace --all-features --locked --no-fail-fast "${targets[@]}" ;;
    coverage)
        exec cargo llvm-cov --workspace --all-features --locked "${targets[@]}" \
            --ignore-filename-regex '(^|/)main\.rs$' --fail-under-lines "${2:-62}"
        ;;
    *) echo 'usage: bash bin/integration.sh [coverage FLOOR]' >&2; exit 2 ;;
esac
