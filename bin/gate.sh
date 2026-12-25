#!/usr/bin/env bash
# ScorchKit's canonical quality gate. Cargo commands run sequentially.

set -uo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR" || exit 2

# shellcheck source=bin/gate-state.sh
. "$ROOT_DIR/bin/gate-state.sh" || exit 2

MODE="full"
case "${1:-}" in
    "") MODE="full" ;;
    --fast | fast) MODE="fast" ;;
    --diff | diff) MODE="diff" ;;
    --full | full) MODE="full" ;;
    *) echo "usage: bin/gate.sh [--fast|--diff|--full]" >&2; exit 2 ;;
esac
[ "${GATE_FAST:-0}" = "1" ] && MODE="fast"

# The workspace lives on a noexec volume on the development Mac. Respect an
# explicit operator choice and otherwise move only Cargo's generated output.
case "$ROOT_DIR" in
    /Volumes/*)
        export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/scorchkit-target-${UID}}"
        ;;
esac

CPU_TOTAL="$(sysctl -n hw.ncpu 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)"
[[ "$CPU_TOTAL" =~ ^[1-9][0-9]*$ ]] || CPU_TOTAL=2
DEFAULT_CPU_BUDGET=$((CPU_TOTAL / 2))
[ "$DEFAULT_CPU_BUDGET" -lt 1 ] && DEFAULT_CPU_BUDGET=1
GATE_CPU_BUDGET="${GATE_CPU_BUDGET:-$DEFAULT_CPU_BUDGET}"
[[ "$GATE_CPU_BUDGET" =~ ^[1-9][0-9]*$ ]] || GATE_CPU_BUDGET="$DEFAULT_CPU_BUDGET"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-$GATE_CPU_BUDGET}"
export RUST_TEST_THREADS="${RUST_TEST_THREADS:-$GATE_CPU_BUDGET}"

COVERAGE_FLOOR=62
COVERAGE_MIN="${SCORCHKIT_COVERAGE_MIN:-$COVERAGE_FLOOR}"
if ! [[ "$COVERAGE_MIN" =~ ^[0-9]+([.][0-9]+)?$ ]]; then
    echo "SCORCHKIT_COVERAGE_MIN must be numeric" >&2
    exit 2
fi
if awk -v current="$COVERAGE_MIN" -v floor="$COVERAGE_FLOOR" \
    'BEGIN { exit !(current + 0 < floor + 0) }'; then
    echo "coverage override below $COVERAGE_FLOOR%; clamped to the baked floor" >&2
    COVERAGE_MIN="$COVERAGE_FLOOR"
fi

echo "cpu budget: $GATE_CPU_BUDGET/$CPU_TOTAL cores"

PASS=0
FAIL=0
SKIP=0
RESULTS=()

run_gate() {
    local label="$1"
    shift
    echo
    echo "==> $label"
    if "$@"; then
        RESULTS+=("PASS  $label")
        PASS=$((PASS + 1))
    else
        RESULTS+=("FAIL  $label")
        FAIL=$((FAIL + 1))
    fi
}

skip_gate() {
    local label="$1"
    local reason="$2"
    RESULTS+=("SKIP  $label ($reason)")
    SKIP=$((SKIP + 1))
}

need() {
    local command_name="$1"
    local install_hint="$2"
    if command -v "$command_name" >/dev/null 2>&1; then
        return 0
    fi
    echo "missing $command_name; install with: $install_hint" >&2
    return 1
}

clippy_matrix() {
    local line states count=0
    local -a flags
    states="$(bash bin/feature-states.sh "$ROOT_DIR")" || {
        echo "feature-state derivation failed" >&2
        return 1
    }
    grep -qx -- '--all-features' <<< "$states" || {
        echo "feature-bearing manifest produced no all-features Clippy state" >&2
        return 1
    }
    while IFS= read -r line; do
        if [ "$line" = '<default>' ]; then
            echo "clippy feature state: $line"
            cargo clippy --workspace --all-targets -- -D warnings </dev/null || return 1
        else
            read -r -a flags <<< "$line"
            echo "clippy feature state: $line"
            cargo clippy --workspace --all-targets "${flags[@]}" -- -D warnings </dev/null \
                || return 1
        fi
        count=$((count + 1))
    done <<< "$states"
    [ "$count" -gt 1 ] || { echo "feature-state matrix is unexpectedly empty" >&2; return 1; }
}

integration_gate() {
    just integration || return 1
    bash bin/console.sh check
}

doc_gate() {
    local output
    output="$(RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps 2>&1)"
    local status=$?
    printf '%s\n' "$output"
    [ "$status" -eq 0 ] || return "$status"
    if grep -q '^warning:' <<< "$output"; then
        echo "cargo doc emitted a warning that did not affect its exit code" >&2
        return 1
    fi
}

audit_gate() {
    need cargo-audit "cargo install cargo-audit --locked" || return 1
    cargo audit || return 1
    cargo audit --no-fetch --file apps/scorchkit-console/Cargo.lock
}

deny_gate() {
    need cargo-deny "cargo install cargo-deny --locked" || return 1
    cargo deny check
}

machete_gate() {
    need cargo-machete "cargo install cargo-machete --locked" || return 1
    cargo machete || return 1
    cargo machete apps/scorchkit-console
}

gitleaks_gate() {
    need gitleaks "brew install gitleaks" || return 1
    gitleaks dir . --no-banner --redact=100
}

shellcheck_gate() {
    need shellcheck "brew install shellcheck" || return 1
    shellcheck -x bin/*.sh .githooks/* || return 1
    bash bin/feature-states.sh --selftest || return 1
    bash bin/release.sh --selftest || return 1
    bash bin/pipeline.sh selftest || return 1
    bash .githooks/pre-commit --selftest || return 1
    GATE_SELFTEST=1 bash bin/gate.sh
}

no_suppressions_gate() {
    local hits ignored blanket
    # The awk program is literal; awk expands its own fields.
    # shellcheck disable=SC2016
    hits="$(find src crates apps/scorchkit-console/src apps/scorchkit-console/tests \
        -type f -name '*.rs' -print0 | xargs -0 awk '
        FNR == 1 { justified = 0 }
        /^[[:space:]]*\/\// {
            if ($0 ~ /JUSTIFICATION:/) justified = 1
            next
        }
        /#!?\[(allow|expect)\(/ {
            if ($0 !~ /JUSTIFICATION:/ && !justified) {
                printf "%s:%d: %s\n", FILENAME, FNR, $0
            }
            justified = 0
            next
        }
        /^[[:space:]]*#\[/ { next }
        { justified = 0 }
    ')"
    if [ -n "$hits" ]; then
        echo "lint suppressions without an adjacent JUSTIFICATION comment:" >&2
        printf '%s\n' "$hits" >&2
        return 1
    fi
    # Attribute checks are anchored so prose that merely documents `#[ignore]`
    # does not become a false positive.
    # shellcheck disable=SC2016
    ignored="$(find src crates tests examples apps/scorchkit-console/src \
        apps/scorchkit-console/tests -type f -name '*.rs' -print0 | xargs -0 awk '
        /^[[:space:]]*#\[ignore([[:space:]]|\])/ &&
        $0 !~ /^[[:space:]]*#\[ignore[[:space:]]*=[[:space:]]*"[^"[:space:]][^"]*"\][[:space:]]*$/ {
            printf "%s:%d: %s\n", FILENAME, FNR, $0
        }
    ')"
    if [ -n "$ignored" ]; then
        echo "ignored tests require a nonempty inline reason:" >&2
        printf '%s\n' "$ignored" >&2
        return 1
    fi
    # shellcheck disable=SC2016
    blanket="$(find src crates tests examples apps/scorchkit-console/src \
        apps/scorchkit-console/tests -type f -name '*.rs' -print0 | xargs -0 awk '
        /^[[:space:]]*#!?\[(allow|expect)\([^]]*(clippy::(all|cargo|nursery|pedantic)|warnings|unused|dead_code)([[:space:],)]|$)/ {
            printf "%s:%d: %s\n", FILENAME, FNR, $0
        }
    ')"
    if [ -n "$blanket" ]; then
        echo "blanket lint-group suppressions are banned:" >&2
        printf '%s\n' "$blanket" >&2
        return 1
    fi
}

source_bans_gate() {
    local unsafe_hits exit_hits transmute_hits
    unsafe_hits="$(find src crates apps/scorchkit-console/src apps/scorchkit-console/tests \
        -type f -name '*.rs' -print0 | xargs -0 grep -nE '(^|[^[:alnum:]_])unsafe[[:space:]]*\{' 2>/dev/null || true)"
    exit_hits="$(find src crates apps/scorchkit-console/src apps/scorchkit-console/tests \
        -type f -name '*.rs' ! -name 'main.rs' -print0 | xargs -0 grep -nE '(std::)?process::exit[[:space:]]*\(' 2>/dev/null || true)"
    transmute_hits="$(find src crates apps/scorchkit-console/src apps/scorchkit-console/tests \
        -type f -name '*.rs' -print0 | xargs -0 grep -nE '(^|[^[:alnum:]_])(std::)?(mem::)?transmute([_:]|[[:space:]]*\()' 2>/dev/null || true)"
    if [ -n "$unsafe_hits$exit_hits$transmute_hits" ]; then
        [ -z "$unsafe_hits" ] || { echo "unsafe blocks are banned:" >&2; printf '%s\n' "$unsafe_hits" >&2; }
        [ -z "$exit_hits" ] || { echo "library process exits are banned:" >&2; printf '%s\n' "$exit_hits" >&2; }
        [ -z "$transmute_hits" ] || { echo "transmute is banned:" >&2; printf '%s\n' "$transmute_hits" >&2; }
        return 1
    fi
}

todo_gate() {
    local hits
    hits="$(
        find src crates docs -type f \( -name '*.rs' -o -name '*.md' \) \
            ! -path 'docs/planning/*' -print0 \
            | xargs -0 grep -nE '(^|[[:space:]])(TODO|FIXME|XXX)([[:space:]]|:|\()' 2>/dev/null \
            || true
    )"
    if [ -n "$hits" ]; then
        echo "actionable TODO/FIXME/XXX markers outside planning documents:" >&2
        printf '%s\n' "$hits" >&2
        return 1
    fi
}

metadata_format_gate() {
    local toml_file
    need cargo-sort "cargo install cargo-sort --locked" || return 1
    need taplo "cargo install taplo-cli --locked" || return 1
    need typos "cargo install typos-cli --locked" || return 1
    cargo sort --check --no-format || return 1
    cargo sort --check --no-format apps/scorchkit-console || return 1
    while IFS= read -r toml_file; do
        [ -f "$toml_file" ] || continue
        taplo fmt --check "$toml_file" || return 1
    done < <(git ls-files --cached --others --exclude-standard -- '*.toml')
    typos || return 1
    bash bin/host-contract.sh --selftest
}

semgrep_gate() {
    need semgrep "pipx install semgrep" || return 1
    semgrep --config .semgrep.yml --error --quiet src crates tests apps/scorchkit-console
}

coverage_gate() {
    need cargo-llvm-cov "cargo install cargo-llvm-cov --locked" || return 1
    bash bin/integration.sh coverage "$COVERAGE_MIN"
}

browser_e2e_gate() {
    need node "install Node.js 22 or newer" || return 1
    need chromedriver "install the ChromeDriver matching the delivery browser" || return 1
    bash bin/console.sh build || return 1
    node tests/conversation_workbench_ui.mjs browser || return 1
    node tests/rustal_console_ui.mjs browser
}

dogfood_render_gate() {
    need node "install Node.js 22 or newer" || return 1
    node tests/conversation_workbench_ui.mjs render || return 1
    node tests/rustal_console_ui.mjs render
}

built_css_gate() {
    need node "install Node.js 22 or newer" || return 1
    node tests/conversation_workbench_ui.mjs css || return 1
    node tests/rustal_console_ui.mjs css
}

database_gate() {
    if [ -z "${DATABASE_URL:-}" ]; then
        echo "DATABASE_URL is required for the delivery-tier database tests" >&2
        return 1
    fi
    cargo test --all-features \
        --test storage \
        --test storage_integration \
        --test mcp_tools \
        --test team_service \
        --test team_recovery
}

contract_gate() {
    cargo test --all-features --test cli --test code_scan --test scan_plan --test mcp_tools
}

offline_review_gate() {
    cargo test --locked --all-features --test cli controls::repairs || return 1
    if [ "$(uname -sm)" = "Darwin arm64" ]; then
        need node "install Node.js 24 or newer" || return 1
        need tmux "install tmux" || return 1
        need python3 "install Python 3.9 or newer" || return 1
        if [ -z "${OMP_BIN:-}" ]; then
            echo "OMP_BIN must name the pinned macOS arm64 binary" >&2
            return 1
        fi
        cargo build --locked --all-features --bin scorchkit || return 1
        node integrations/omp/test.ts "$OMP_BIN" "${CARGO_TARGET_DIR:-target}/debug/scorchkit" || return 1
        python3 -I integrations/inventory/test_provider.py "$OMP_BIN" || return 1
        node integrations/omp/operator_confinement.ts "$OMP_BIN" || return 1
        node integrations/omp/operator_persona.ts || return 1
        python3 -I integrations/omp/engagement_scoring.py || return 1
        python3 -I integrations/omp/ladder_validate.py || return 1
        python3 -I integrations/omp/web_session_capability.py || return 1
        python3 -I integrations/omp/acceptance_harness.py || return 1
        python3 -I integrations/status/test.py "${CARGO_TARGET_DIR:-target}/debug/scorchkit" || return 1
        cargo build --locked --all-features --example scorchkit-reader || return 1
        python3 -I integrations/reader/test.py "$OMP_BIN" \
            "${CARGO_TARGET_DIR:-target}/debug/examples/scorchkit-reader" \
            "${CARGO_TARGET_DIR:-target}/debug/scorchkit" || return 1
        if [ -z "${OMP_LICENSE:-}" ]; then
            echo "OMP_LICENSE must name the pinned OMP 19.8.4 license file" >&2
            return 1
        fi
        python3 -I integrations/reader/test_package.py "$OMP_BIN" \
            "${CARGO_TARGET_DIR:-target}/debug/examples/scorchkit-reader" "$OMP_LICENSE"
    else
        echo "Portable Rust replay only. OMP qualification requires the macOS arm64 CI job."
    fi
}

gate_selftest() {
    local actual expected
    actual="$(grep -oE '(run_gate|skip_gate) "gate:[0-9]+' bin/gate.sh \
        | sed -E 's/.*gate:([0-9]+)/\1/' | sort -n -u | tr '\n' ' ')"
    expected="$(seq 1 23 | grep -Ev '^(16|20)$' | tr '\n' ' ')"
    [ "$actual" = "$expected" ] || {
        echo "gate selftest failed: unexpected active gate IDs, saw: $actual" >&2
        return 1
    }
    grep -q 'scorchkit_write_gate_receipt' bin/gate.sh || {
        echo "gate selftest failed: delivery receipt writer is not wired" >&2
        return 1
    }
    if ! grep -q 'node tests/conversation_workbench_ui.mjs browser' bin/gate.sh \
        || ! grep -q 'node tests/conversation_workbench_ui.mjs render' bin/gate.sh \
        || ! grep -q 'node tests/conversation_workbench_ui.mjs css' bin/gate.sh \
        || ! grep -q 'node tests/rustal_console_ui.mjs browser' bin/gate.sh \
        || ! grep -q 'node tests/rustal_console_ui.mjs render' bin/gate.sh \
        || ! grep -q 'node tests/rustal_console_ui.mjs css' bin/gate.sh \
        || ! grep -q 'bash bin/console.sh check' bin/gate.sh; then
        echo "gate selftest failed: delivery UI evidence is not wired" >&2
        return 1
    fi
    if ! grep -Eq '^[[:space:]]+python3 -I integrations/inventory/test_provider[.]py .* [|][|] return 1$' bin/gate.sh \
        || ! grep -Eq '^[[:space:]]+python3 -I integrations/inventory/test_provider[.]py ' .github/workflows/ci.yml; then
        echo "gate selftest failed: inventory provider replay missing from delivery or CI" >&2
        return 1
    fi
    grep -q 'node integrations/omp/operator_confinement.ts' bin/gate.sh || {
        echo "gate selftest failed: operator tool-confinement test is not wired" >&2
        return 1
    }
    grep -q 'node integrations/omp/operator_persona.ts' bin/gate.sh || {
        echo "gate selftest failed: operator persona test is not wired" >&2
        return 1
    }
    grep -q 'python3 -I integrations/omp/engagement_scoring.py' bin/gate.sh || {
        echo "gate selftest failed: engagement scoring test is not wired" >&2
        return 1
    }
    grep -q 'python3 -I integrations/omp/ladder_validate.py' bin/gate.sh || {
        echo "gate selftest failed: ladder validator is not wired" >&2
        return 1
    }
    grep -q 'python3 -I integrations/omp/web_session_capability.py' bin/gate.sh || {
        echo "gate selftest failed: web session capability guard is not wired" >&2
        return 1
    }
    grep -q 'python3 -I integrations/omp/acceptance_harness.py' bin/gate.sh || {
        echo "gate selftest failed: acceptance harness test is not wired" >&2
        return 1
    }
    echo "gate selftest OK (active gate IDs and receipt writer)"
}

if [ "${GATE_SELFTEST:-0}" = "1" ]; then
    gate_selftest
    exit $?
fi

run_gate "gate:1 rustfmt" cargo fmt --all -- --check
run_gate "gate:2 clippy feature matrix" clippy_matrix
run_gate "gate:3 integration" integration_gate
run_gate "gate:4 rustdoc" doc_gate
run_gate "gate:5 cargo-audit" audit_gate
run_gate "gate:6 cargo-deny" deny_gate
run_gate "gate:7 cargo-machete" machete_gate
run_gate "gate:8 gitleaks" gitleaks_gate
run_gate "gate:9 shellcheck" shellcheck_gate
run_gate "gate:10 justified suppressions" no_suppressions_gate
run_gate "gate:11 source bans" source_bans_gate
run_gate "gate:12 doc TODOs" todo_gate
run_gate "gate:13 TOML and spelling" metadata_format_gate
run_gate "gate:14 semgrep" semgrep_gate
STATIC_FAILURES="$FAIL"

if [ "$MODE" = "fast" ]; then
    skip_gate "gate:15 coverage" "fast mode"
    skip_gate "gate:17 browser e2e" "fast mode"
    skip_gate "gate:18 website dogfood render" "fast mode"
    skip_gate "gate:19 built CSS sheets" "fast mode"
    skip_gate "gate:21 PostgreSQL integration" "fast mode"
    skip_gate "gate:22 CLI and MCP contracts" "fast mode"
    skip_gate "gate:23 offline review" "fast mode"
elif [ "$STATIC_FAILURES" -gt 0 ]; then
    skip_gate "gate:15 coverage" "static prerequisite failed"
    skip_gate "gate:17 browser e2e" "static prerequisite failed"
    skip_gate "gate:18 website dogfood render" "static prerequisite failed"
    skip_gate "gate:19 built CSS sheets" "static prerequisite failed"
    skip_gate "gate:21 PostgreSQL integration" "static prerequisite failed"
    skip_gate "gate:22 CLI and MCP contracts" "static prerequisite failed"
    skip_gate "gate:23 offline review" "static prerequisite failed"
else
    run_gate "gate:15 coverage" coverage_gate
    run_gate "gate:17 browser e2e" browser_e2e_gate
    run_gate "gate:18 website dogfood render" dogfood_render_gate
    run_gate "gate:19 built CSS sheets" built_css_gate
    run_gate "gate:21 PostgreSQL integration" database_gate
    run_gate "gate:22 CLI and MCP contracts" contract_gate
    run_gate "gate:23 offline review" offline_review_gate
fi

echo
echo "== gate summary ($MODE) =="
for result in "${RESULTS[@]}"; do
    echo "  $result"
done
echo "  $PASS passed, $FAIL failed, $SKIP skipped"

if [ "$FAIL" -gt 0 ]; then
    echo "GATE RED — fix at source"
    exit 1
fi

echo "GATE GREEN [$MODE]"
if [ "$MODE" != "fast" ]; then
    SCORCHKIT_GATE_MODE="$MODE" scorchkit_write_gate_receipt || exit 1
    echo "delivery receipt: $SCORCHKIT_GATE_RECEIPT"
fi
