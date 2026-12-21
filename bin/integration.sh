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
        # An instrumented child with a cleared environment can write LLVM's
        # default profile in the workspace. Leave pre-existing files alone.
        root="$(jq -ej '.workspace_root' <<< "$metadata")"
        target="$(jq -ej '.target_directory' <<< "$metadata")"
        before=("$root"/default_*.profraw)
        status=0
        cargo llvm-cov --workspace --all-features --locked "${targets[@]}" \
            --ignore-filename-regex '(^|/)main\.rs$' --fail-under-lines "${2:-62}" || status=$?

        # Preserve Cargo's exit code if housekeeping also fails under set -e.
        if (( status != 0 )); then
            trap 'exit "$status"' EXIT
        fi
        # Keep unmatched raw data separate from the report, even on failure.
        saved=""
        for profile in "$root"/default_*.profraw; do
            [[ -f "$profile" && ! -L "$profile" ]] || continue
            [[ "${profile##*/}" =~ ^default_[0-9]+_[0-9]+_[0-9]+\.profraw$ ]] || continue
            for old in "${before[@]}"; do
                [[ "$profile" != "$old" ]] || continue 2
            done
            if [[ -s "$profile" ]]; then
                magic="$(od -An -N8 -tx1 "$profile" | tr -d '[:space:]')"
                [[ "$magic" == 8172666f72706cff || "$magic" == ff6c70726f667281 ]] || continue
            fi
            if [[ -z "$saved" ]]; then
                saved="$(mktemp -d "$target/coverage-profiles.XXXXXXXX")"
                printf 'Supplemental LLVM profiles: %s\n' "$saved"
            fi
            mv "$profile" "$saved/"
        done
        exit "$status"
        ;;
    *) echo 'usage: bash bin/integration.sh [coverage FLOOR]' >&2; exit 2 ;;
esac
