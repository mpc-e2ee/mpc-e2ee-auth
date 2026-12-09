#!/usr/bin/env bash
# Run all Signal test families (including the full AGMPC benchmark) under the
# WAN2 network profile: RTT 20ms (10ms one-way delay), 1gbit bandwidth.
#
# Self-contained: invokes run_env_helper.sh directly for each test with WAN2
# parameters — no per-test wan2 wrapper scripts needed.
# Uses unshare network namespace (MODE=ns), so no sudo/root required.

if [ -z "${BASH_VERSION:-}" ]; then
    exec bash "$0" "$@"
fi

set -euo pipefail

HERE=$(cd "$(dirname "$0")"; pwd)

# Every log produced by this suite (script mirrors, per-party logs, timing
# summaries) lands under logs/exp_wan2.
EXP_ROOT="$HERE/logs/exp_wan2"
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

# WAN2 network parameters
ENV_NAME="wan2"
DELAY="10ms"
RATE="1gbit"
LIMIT="100000"

# Test entries: "mirror_name|base_script". Each base script writes its
# per-party logs under $LOG_ROOT (its default LOG_DIR).
entries=(
    "wan2_signal|$HERE/run_signal.sh"
    "wan2_srauthn|$HERE/run_srauthn.sh"
    "wan2_e2e|$HERE/run_e2e.sh"
    "wan2_e2e_srauthn|$HERE/run_e2e_srauthn.sh"
    "wan2_phase_time|$HERE/run_signal_phase_time.sh"
    "wan2_phase_time_recv|$HERE/run_signal_phase_time_recv.sh"
    "wan2_encrypt_benchmark|$HERE/run_signal_encrypt_benchmark.sh"
    "wan2_benchmark_agmpc|$HERE/run_benchmark_agmpc.sh"
)

echo "WAN2 profile: delay=$DELAY rate=$RATE limit=$LIMIT"
echo "Logs go to: $EXP_ROOT"
echo "Will run ${#entries[@]} tests:"
for entry in "${entries[@]}"; do
    IFS='|' read -r mirror base <<< "$entry"
    echo "  - $mirror  ($(basename "$base"))"
done

declare -a names statuses durations
failed=0

for entry in "${entries[@]}"; do
    IFS='|' read -r mirror base <<< "$entry"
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
