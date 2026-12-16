#!/usr/bin/env bash
# Shared worktree fingerprint used by the delivery gate and pre-commit hook.

SCORCHKIT_PROJECT_ROOT="${SCORCHKIT_PROJECT_ROOT:-$(git rev-parse --show-toplevel 2>/dev/null || pwd)}"
SCORCHKIT_GIT_DIR="$(git -C "$SCORCHKIT_PROJECT_ROOT" rev-parse --absolute-git-dir 2>/dev/null || true)"
SCORCHKIT_GIT_DIR="${SCORCHKIT_GIT_DIR:-$SCORCHKIT_PROJECT_ROOT/.git}"
SCORCHKIT_GATE_RECEIPT="${SCORCHKIT_GATE_RECEIPT:-$SCORCHKIT_GIT_DIR/scorchkit-gate-receipt}"

scorchkit_gate_state_hash() {
    local root="$SCORCHKIT_PROJECT_ROOT"
    local digest entry_count=0 file file_list fingerprint head manifest state_failed=0 target

    if ! command -v shasum >/dev/null 2>&1 || ! command -v mktemp >/dev/null 2>&1; then
        printf 'hash-tool-missing-%s\n' "$$"
        return 0
    fi

    file_list="$(mktemp "${TMPDIR:-/tmp}/scorchkit-gate-files.XXXXXX")" || {
        printf 'hash-read-failed-%s\n' "$$"
        return 0
    }
    manifest="$(mktemp "${TMPDIR:-/tmp}/scorchkit-gate-manifest.XXXXXX")" || {
        rm -f "$file_list"
        printf 'hash-read-failed-%s\n' "$$"
        return 0
    }

    if ! {
        cd "$root" 2>/dev/null && {
            git ls-files -z -- . 2>/dev/null
            git ls-files -z --others --exclude-standard -- . 2>/dev/null
            git diff --cached --name-only --diff-filter=D -z -- . 2>/dev/null
        } | LC_ALL=C sort -z -u > "$file_list"
    }; then
        rm -f "$file_list" "$manifest"
        printf 'hash-read-failed-%s\n' "$$"
        return 0
    fi

    head="$(git -C "$root" rev-parse HEAD 2>/dev/null || printf 'no-head')"
    printf 'HEAD\0%s\0' "$head" > "$manifest"
    while IFS= read -r -d '' file; do
        if [ -L "$root/$file" ]; then
            target="$(readlink "$root/$file" 2>/dev/null)" || {
                state_failed=1
                break
            }
            printf 'PATH\0%s\0SYMLINK\0%s\0' "$file" "$target" >> "$manifest"
        elif [ -f "$root/$file" ]; then
            digest="$(shasum -a 256 < "$root/$file" 2>/dev/null | awk '{print $1}')"
            [ -n "$digest" ] || {
                state_failed=1
                break
            }
            printf 'PATH\0%s\0FILE\0%s\0' "$file" "$digest" >> "$manifest"
        else
            continue
        fi
        entry_count=$((entry_count + 1))
    done < "$file_list"
    rm -f "$file_list"

    if [ "$state_failed" -ne 0 ]; then
        rm -f "$manifest"
        printf 'hash-read-failed-%s\n' "$$"
        return 0
    fi

    if [ "$entry_count" -eq 0 ]; then
        rm -f "$manifest"
        printf 'hash-empty-%s\n' "$$"
        return 0
    fi

    fingerprint="$(shasum -a 256 < "$manifest" 2>/dev/null | awk '{print $1}')"
    rm -f "$manifest"
    if [ -z "$fingerprint" ]; then
        printf 'hash-read-failed-%s\n' "$$"
    else
        printf '%s\n' "$fingerprint"
    fi
}

scorchkit_write_gate_receipt() {
    local fingerprint temporary mode="${SCORCHKIT_GATE_MODE:-}"
    case "$mode" in diff | full) ;; *) return 1 ;; esac
    fingerprint="$(scorchkit_gate_state_hash)"
    case "$fingerprint" in
        "" | hash-*)
            echo "delivery receipt was not written: worktree fingerprint failed" >&2
            return 1
            ;;
    esac
    temporary="$(mktemp "$SCORCHKIT_GATE_RECEIPT.XXXXXX")" || {
        echo "delivery receipt was not written: could not create a temporary receipt" >&2
        return 1
    }
    if ! {
        printf 'version=3\n'
        printf 'worktree_sha256=%s\n' "$fingerprint"
        printf 'mode=%s\n' "$mode"
    } > "$temporary"; then
        rm -f "$temporary"
        return 1
    fi
    mv "$temporary" "$SCORCHKIT_GATE_RECEIPT"
}

scorchkit_gate_receipt_value() {
    local key="$1"
    awk -v key="$key" '
        index($0, key "=") == 1 {
            count++
            value = substr($0, length(key) + 2)
        }
        END {
            if (count != 1) exit 1
            print value
        }
    ' "$SCORCHKIT_GATE_RECEIPT"
}

scorchkit_gate_receipt_mode() {
    [ -f "$SCORCHKIT_GATE_RECEIPT" ] && [ ! -L "$SCORCHKIT_GATE_RECEIPT" ] || return 1
    scorchkit_gate_receipt_value mode
}

scorchkit_verify_gate_receipt() {
    local expected mode
    [ -f "$SCORCHKIT_GATE_RECEIPT" ] && [ ! -L "$SCORCHKIT_GATE_RECEIPT" ] || return 1
    [ "$(wc -l < "$SCORCHKIT_GATE_RECEIPT" | tr -d '[:space:]')" = 3 ] || return 1
    [ "$(scorchkit_gate_receipt_value version)" = 3 ] || return 1
    expected="$(scorchkit_gate_receipt_value worktree_sha256)" || return 1
    [[ "$expected" =~ ^[0-9a-f]{64}$ ]] || return 1
    mode="$(scorchkit_gate_receipt_mode)" || return 1
    case "$mode" in diff | full) ;; *) return 1 ;; esac
    [ "$expected" = "$(scorchkit_gate_state_hash)" ]
}
