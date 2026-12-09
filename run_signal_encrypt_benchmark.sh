#!/usr/bin/env bash

if [ -z "${BASH_VERSION:-}" ]; then
    exec bash "$0" "$@"
fi

set -euo pipefail

HERE=$(cd "$(dirname "$0")"; pwd)
SPDZROOT="$HERE"
SCRIPT_OUTPUT_LOG="${LOG_ROOT:-$SPDZROOT/logs}/$(basename "$0" .sh).log"
mkdir -p "$(dirname "$SCRIPT_OUTPUT_LOG")"
: > "$SCRIPT_OUTPUT_LOG"
exec > >(tee -a "$SCRIPT_OUTPUT_LOG") 2>&1

PORT=${PORT:-23000}
RUNS=${RUNS:-5}
JOBS=${JOBS:-4}
LOG_DIR=${LOG_DIR:-${LOG_ROOT:-logs}/signal-encrypt-benchmark}

cd "$SPDZROOT"
mkdir -p "$LOG_DIR"

PARTY_0_LOG="$LOG_DIR/output_signal_encrypt_party_0.log"
PARTY_1_LOG="$LOG_DIR/output_signal_encrypt_party_1.log"
SUMMARY_LOG="$LOG_DIR/output_signal_encrypt.log"
: > "$PARTY_0_LOG"
: > "$PARTY_1_LOG"
: > "$SUMMARY_LOG"

echo "Building Signal-in-SMPC encrypt benchmark and seven sized circuits ..."
env -u DEBUG make -j"$JOBS" signal-encrypt-benchmark

pids=()
cleanup() {
    if ((${#pids[@]} > 0)); then
        kill "${pids[@]}" 2>/dev/null || true
    fi
}
trap cleanup EXIT INT TERM

./signal-ag2pc-encrypt-benchmark.x 0 "$PORT" "$RUNS" \
    > "$PARTY_0_LOG" 2>&1 &
pids+=("$!")
./signal-ag2pc-encrypt-benchmark.x 1 "$PORT" "$RUNS" \
    > "$PARTY_1_LOG" 2>&1 &
pids+=("$!")

run_status=0
set +e
for pid in "${pids[@]}"; do
    wait "$pid"
    status=$?
    if ((status != 0 && run_status == 0)); then
        run_status=$status
    fi
done
set -e
pids=()
trap - EXIT INT TERM

expected=$((7 * RUNS))
verification_0=$(grep -c 'verification=ok$' "$PARTY_0_LOG" || true)
verification_1=$(grep -c 'verification=ok$' "$PARTY_1_LOG" || true)
if ((verification_0 != expected || verification_1 != expected)); then
    echo "ERROR: expected $expected successful cases per party; got party0=$verification_0 party1=$verification_1" >&2
    run_status=1
fi

awk -v expected_runs="$RUNS" '
function field_value(name,    i, pair) {
    for (i = 3; i <= NF; ++i) {
        split($i, pair, "=")
        if (pair[1] == name)
            return pair[2]
    }
    return ""
}
/^\[signal-in-smpc encrypt\]/ && /phase=/ {
    party = field_value("party")
    size = field_value("size")
    bytes = field_value("bytes")
    run = field_value("run")
    phase = field_value("phase")
    seconds = field_value("seconds") + 0
    key = party SUBSEP size SUBSEP run SUBSEP phase
    measured[key] = seconds
    size_bytes[size] = bytes
}
END {
    order[1] = "16B"
    order[2] = "32B"
    order[3] = "64B"
    order[4] = "128B"
    order[5] = "256B"
    order[6] = "512B"
    order[7] = "1KB"
    print "Signal-in-SMPC encrypt benchmark"
    print "aggregation: per-run maximum of party 0 and party 1"
    printf("%-8s %8s %14s %14s %14s\n", "size", "runs", "offline(s)", "online(s)", "total(s)")
    missing = 0
    for (i = 1; i <= 7; ++i) {
        size = order[i]
        offline_sum = online_sum = total_sum = 0
        for (run = 1; run <= expected_runs; ++run) {
            for (p = 1; p <= 3; ++p) {
                phase = p == 1 ? "offline" : (p == 2 ? "online" : "total")
                key0 = "0" SUBSEP size SUBSEP run SUBSEP phase
                key1 = "1" SUBSEP size SUBSEP run SUBSEP phase
                if (!(key0 in measured) || !(key1 in measured)) {
                    missing++
                    continue
                }
                wall = measured[key0] > measured[key1] ? measured[key0] : measured[key1]
                if (phase == "offline") offline_sum += wall
                else if (phase == "online") online_sum += wall
                else total_sum += wall
            }
        }
        printf("%-8s %8d %14.6f %14.6f %14.6f\n",
               size, expected_runs,
               offline_sum / expected_runs,
               online_sum / expected_runs,
               total_sum / expected_runs)
    }
    if (missing)
        printf("WARNING: %d party measurements missing\n", missing)
}
' "$PARTY_0_LOG" "$PARTY_1_LOG" | tee "$SUMMARY_LOG"

echo "party logs: $PARTY_0_LOG, $PARTY_1_LOG"
echo "summary: $SUMMARY_LOG"
exit "$run_status"
