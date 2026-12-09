#!/usr/bin/env bash
# Run all Signal test families (excluding the full benchmark) under the WAN4
# network profile: RTT 200ms (100ms one-way delay), 50mbit bandwidth.
#
# Self-contained: invokes run_env_helper.sh directly for each test with WAN4
# parameters — no per-test wan4 wrapper scripts needed.
# Uses unshare network namespace (MODE=ns), so no sudo/root required.

if [ -z "${BASH_VERSION:-}" ]; then
    exec bash "$0" "$@"
fi

set -euo pipefail

HERE=$(cd "$(dirname "$0")"; pwd)

# Every log produced by this suite (script mirrors, per-party logs, timing
# summaries) lands under logs/exp_wan4.
EXP_ROOT="$HERE/logs/exp_wan4"
export LOG_ROOT="$EXP_ROOT"
mkdir -p "$EXP_ROOT"

# Mirror this script's entire output to its own log file under logs/
SCRIPT_OUTPUT_LOG="$EXP_ROOT/$(basename "$0" .sh).log"
: > "$SCRIPT_OUTPUT_LOG"
exec > >(tee -a "$SCRIPT_OUTPUT_LOG") 2>&1

# Must NOT run as root (unshare --user --map-root-user breaks under real root).
if ((EUID == 0)); then
    echo "ERROR: do not run $(basename "$0") with sudo/root." >&2
    exit 1
fi

# WAN4 network parameters
ENV_NAME="wan4"
DELAY="100ms"
RATE="50mbit"
LIMIT="100000"

# Test entries: "mirror_name|base_script|log_dir"
entries=(
    "wan4_signal|$HERE/run_signal.sh|$HERE/logs/$ENV_NAME"
    "wan4_srauthn|$HERE/run_srauthn.sh|$HERE/logs/$ENV_NAME"
    "wan4_e2e|$HERE/run_e2e.sh|$HERE/logs/$ENV_NAME"
    "wan4_e2e_srauthn|$HERE/run_e2e_srauthn.sh|$HERE/logs/$ENV_NAME"
    "wan4_phase_time|$HERE/run_signal_phase_time.sh|$HERE/logs/$ENV_NAME"
    "wan4_phase_time_recv|$HERE/run_signal_phase_time_recv.sh|$HERE/logs/$ENV_NAME"
    "wan4_encrypt_benchmark|$HERE/run_signal_encrypt_benchmark.sh|$HERE/logs/signal-encrypt-benchmark/$ENV_NAME"
)

echo "WAN4 profile: delay=$DELAY rate=$RATE limit=$LIMIT"
echo "Will run ${#entries[@]} tests (run_benchmark_* excluded):"
for entry in "${entries[@]}"; do
    IFS='|' read -r mirror base logdir <<< "$entry"
    echo "  - $mirror  ($(basename "$base"))"
done

declare -a names statuses durations
failed=0

for entry in "${entries[@]}"; do
    IFS='|' read -r mirror base logdir <<< "$entry"
    printf '\n===== running %s =====\n' "$mirror"

    # Kill leftover processes from the previous test to avoid port conflicts.
    pkill -f 'signal-ag2pc-runner\.x' 2>/dev/null || true
    pkill -f 'signal-.*-party\.x' 2>/dev/null || true
    sleep 3

    start=$SECONDS
    set +e
    MIRROR_NAME="$mirror" \
    ENV="$ENV_NAME" \
    MODE="ns" \
    RUN_DELAY="$DELAY" \
    RUN_RATE="$RATE" \
    RUN_LIMIT="$LIMIT" \
    LOG_DIR="$logdir" \
    BASE="$base" \
    "$HERE/run_env_helper.sh" "$@"
    status=$?
    set -e

    duration=$((SECONDS - start))
    names+=("$mirror")
    statuses+=("$status")
    durations+=("$duration")
    if ((status != 0)); then
        failed=1
        echo "ERROR: $mirror exited with status $status (continuing)"
    fi
done

printf '\n===== summary =====\n'
for i in "${!names[@]}"; do
    if ((statuses[i] == 0)); then
        printf 'OK    %-45s %5ss\n' "${names[$i]}" "${durations[$i]}"
    else
        printf 'FAIL  %-45s %5ss (status %s)\n' "${names[$i]}" "${durations[$i]}" "${statuses[$i]}"
    fi
done

exit "$failed"
