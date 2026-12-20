#!/usr/bin/env bash
# Keep CI-only compilers and backup clients independent of whichever binaries a runner inherited.
set -euo pipefail

case "${1:-}" in
    gitleaks)
        test "$(uname -sm)" = "Linux x86_64"
        work="$(mktemp -d)"
        trap 'rm -rf -- "$work"' EXIT
        archive="$work/gitleaks.tar.gz"
        curl --fail --silent --show-error --location --max-time 120 --max-filesize 16777216 \
            --proto '=https' --proto-redir '=https' \
            https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz \
            -o "$archive"
        printf '%s  %s\n' 551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb \
            "$archive" | sha256sum -c -
        tar -xzf "$archive" -C "$work" gitleaks
        test "$("$work/gitleaks" version)" = 8.30.1
        install -D -m 0755 "$work/gitleaks" "$HOME/.local/bin/gitleaks"
        ;;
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
        echo 'usage: bash bin/ci-tools.sh gitleaks|machete|postgres' >&2
        exit 2
        ;;
esac
