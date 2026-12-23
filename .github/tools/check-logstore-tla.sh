#!/usr/bin/env bash
set -euo pipefail

jar=$(realpath "${1:?pass the path to tla2tools.jar}")
cd "$(dirname "$0")/../../spec"
work=$(mktemp -d)
trap 'rm -r -- "$work"' EXIT

check() {
    local module=$1 config=$2 expected=${3:-} status=0
    local log="$work/$config.log"
    echo "Checking $config"
    java -XX:+UseParallelGC -Xmx2g -cp "$jar" tlc2.TLC -workers 3 \
        -metadir "$work/$config" -config "$config.cfg" "$module" >"$log" 2>&1 || status=$?
    if [[ -z "$expected" ]]; then
        if [[ $status != 0 ]] || ! grep -Fq 'Model checking completed. No error has been found.' "$log"; then
            cat "$log"
            return 1
        fi
    elif [[ $status != 12 ]] || ! grep -Fxq "Error: Invariant $expected is violated." "$log"; then
        cat "$log"
        return 1
    fi
    grep -E '^Error: Invariant|^[0-9]+ states generated|^Finished in' "$log"
}

check RawLogStore RawLogStoreSkipFence RecoveryLegal
check RawLogStore RawLogStoreVulnerable RecoveryLegal
check RawLogStore RawLogStoreBuggy RecoveryLegal
check RawLogStore RawLogStore
check RawLogStore RawLogStoreTwoLba
check RawLogStoreSnapshots RawLogStoreSkipDrain CrashReplay
check RawLogStoreSnapshots RawLogStoreDropHistory CrashReplay
check RawLogStoreSnapshots RawLogStoreSnapshots
