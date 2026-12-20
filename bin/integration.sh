#!/usr/bin/env bash
# Select Cargo integration targets explicitly in both normal and coverage builds.
set -euo pipefail

metadata="$(cargo metadata --locked --no-deps --format-version 1)"
# Native jq on Windows can translate newlines. Emit no line breaks and
# terminate each name with a tab. A final record separator distinguishes
# the whole list from a prefix cut off after a complete name.
names="$(jq -ej '
    [.packages[].targets[] | select(.kind == ["test"]) | .name] | unique
    | if length == 0 then error("no integration targets")
      elif any(.[]; type != "string" or length == 0 or test("[[:cntrl:]]"))
      then error("invalid integration target name")
      else (.[] + "\t"), "\u001e" end
' <<< "$metadata")"
if [[ "$names" != *$'\t\x1e' ]]; then
    echo 'incomplete integration target list' >&2
    exit 1
fi
targets=()
while IFS= read -r -d $'\t' name; do
    targets+=(--test "$name")
done <<< "$names"

case "${1:-integration}" in
    integration) exec cargo test --workspace --all-features --locked --no-fail-fast "${targets[@]}" ;;
    coverage)
        exec cargo llvm-cov --workspace --all-features --locked "${targets[@]}" \
            --ignore-filename-regex '(^|/)main\.rs$' --fail-under-lines "${2:-62}"
        ;;
    *) echo 'usage: bash bin/integration.sh [coverage FLOOR]' >&2; exit 2 ;;
esac
