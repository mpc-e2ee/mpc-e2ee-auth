#!/usr/bin/env bash
# Run all Signal test families (including the full AGMPC benchmark) under the
# LAN network profile: RTT ~4ms (2ms one-way delay), 1gbit bandwidth.
#
# Self-contained: invokes run_env_helper.sh directly for each test — no
# per-test lan wrapper scripts needed.
# NOTE on modes: the six standard tests use MODE=host (sudo tc on the host
# loopback), while encrypt_benchmark and benchmark_agmpc use MODE=ns
# (unshare). Because host-mode entries need sudo, this script caches sudo
# credentials up front; because ns entries are present, it must NOT be run
# as root.

if [ -z "${BASH_VERSION:-}" ]; then
    exec bash "$0" "$@"
fi

set -euo pipefail

HERE=$(cd "$(dirname "$0")"; pwd)

# Every log produced by this suite (script mirrors, per-party logs, timing
# summaries) lands under logs/exp_lan.
EXP_ROOT="$HERE/logs/exp_lan"
export LOG_ROOT="$EXP_ROOT"
mkdir -p "$EXP_ROOT"

# Mirror this script's entire output to its own log file under logs/
SCRIPT_OUTPUT_LOG="$EXP_ROOT/$(basename "$0" .sh).log"
: > "$SCRIPT_OUTPUT_LOG"
exec > >(tee -a "$SCRIPT_OUTPUT_LOG") 2>&1

# Must NOT run as root: the ns-mode entries rely on 'unshare --user
# --map-root-user', which breaks under real root.
if ((EUID == 0)); then
    echo "ERROR: do not run $(basename "$0") with sudo/root." >&2
    echo "Run it as a normal user; host-mode entries call sudo internally." >&2
    exit 1
fi

# Ask for the sudo password once up front, then keep the cached credentials
# alive in the background so the MODE=host entries (sudo tc) never prompt again.
SUDO_KEEPALIVE_PID=
if command -v sudo >/dev/null; then
    echo "Caching sudo credentials for the host-mode entries ..."
    sudo -v
    ( while kill -0 "$$" 2>/dev/null; do sudo -n -v 2>/dev/null || true; sleep 60; done ) &
    SUDO_KEEPALIVE_PID=$!
fi

stop_sudo_keepalive() {
    if [ -n "$SUDO_KEEPALIVE_PID" ]; then
        kill "$SUDO_KEEPALIVE_PID" 2>/dev/null || true
    fi
}
trap stop_sudo_keepalive EXIT INT TERM

# LAN network parameters
ENV_NAME="lan"
DELAY="2ms"
RATE="1gbit"
LIMIT="100000"

# Test entries: "mirror_name|base_script|mode". Each base script writes its
# per-party logs under $LOG_ROOT (its default LOG_DIR).
entries=(
    "lan_signal|$HERE/run_signal.sh|host"
    "lan_srauthn|$HERE/run_srauthn.sh|host"
    "lan_e2e|$HERE/run_e2e.sh|host"
    "lan_e2e_srauthn|$HERE/run_e2e_srauthn.sh|host"
    "lan_phase_time|$HERE/run_signal_phase_time.sh|host"
    "lan_phase_time_recv|$HERE/run_signal_phase_time_recv.sh|host"
    "lan_encrypt_benchmark|$HERE/run_signal_encrypt_benchmark.sh|ns"
    "lan_benchmark_agmpc|$HERE/run_benchmark_agmpc.sh|ns"
)

echo "LAN profile: delay=$DELAY rate=$RATE limit=$LIMIT"
echo "Logs go to: $EXP_ROOT"
echo "Will run ${#entries[@]} tests:"
for entry in "${entries[@]}"; do
    IFS='|' read -r mirror base mode <<< "$entry"
    echo "  - $mirror  ($(basename "$base"), mode=$mode)"
done

declare -a names statuses durations
failed=0

for entry in "${entries[@]}"; do
    IFS='|' read -r mirror base mode <<< "$entry"
    printf '\n===== running %s =====\n' "$mirror"

    # Kill leftover processes from the previous test to avoid port conflicts.
    pkill -f 'signal-ag2pc-runner\.x' 2>/dev/null || true
    pkill -f 'signal-.*-party\.x' 2>/dev/null || true
    sleep 3

    start=$SECONDS
    set +e
    MIRROR_NAME="$mirror" \
    ENV="$ENV_NAME" \
    MODE="$mode" \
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
