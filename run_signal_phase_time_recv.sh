#!/usr/bin/env bash

if [ -z "${BASH_VERSION:-}" ]; then
    exec bash "$0" "$@"
fi

set -euo pipefail

HERE=$(cd "$(dirname "$0")"; pwd)

# Mirror this script's entire output to its own log file under $LOG_ROOT
LOG_ROOT="${LOG_ROOT:-$HERE/logs}"
SCRIPT_OUTPUT_LOG="$LOG_ROOT/$(basename "$0" .sh).log"
mkdir -p "$LOG_ROOT"
: > "$SCRIPT_OUTPUT_LOG"
exec > >(tee -a "$SCRIPT_OUTPUT_LOG") 2>&1
if [ -f "$HERE/Makefile" ]; then
    SPDZROOT=$HERE
else
    SPDZROOT=$HERE/..
fi
SIGNAL_BACKEND=${SIGNAL_BACKEND:-ag2pc}
case "$SIGNAL_BACKEND" in
    ag2pc)
        DEFAULT_TARGET=signal-phase-time-recv-ag2pc
        SERVER_BIN=signal-phase-time-recv-ag2pc-server-party.x
        ;;
    *)
        echo "unsupported SIGNAL_BACKEND: $SIGNAL_BACKEND (only ag2pc is supported; the semi-honest backend was removed)" >&2
        exit 2
        ;;
esac
TARGET=${1:-$DEFAULT_TARGET}
JOBS=${JOBS:-10}
LOG_DIR=${LOG_DIR:-$LOG_ROOT/phase-time-recv}
SERVER_START_DELAY=${SERVER_START_DELAY:-0}

cd "$SPDZROOT"

mkdir -p "$LOG_DIR"

env -u DEBUG make -j"$JOBS" "$TARGET"

pids=()
cleanup() {
    if ((${#pids[@]} > 0)); then
        kill "${pids[@]}" 2>/dev/null || true
    fi
}
trap cleanup EXIT INT TERM

./"$SERVER_BIN" 0 > "$LOG_DIR/output_server_0.log" 2>&1 &
pids+=("$!")

./"$SERVER_BIN" 1 > "$LOG_DIR/output_server_1.log" 2>&1 &
pids+=("$!")

sleep "$SERVER_START_DELAY"

set +e
./signal-phase-time-recv-client-party.x > "$LOG_DIR/output_client.log" 2>&1
client_status=$?

server_status=0
for pid in "${pids[@]}"; do
    wait "$pid" || server_status=$?
done
set -e

trap - EXIT INT TERM

echo ""
echo "===== Phase-Time (SetupReceiver) Results ====="
echo ""
echo "--- Server (player 0) ---"
grep -E "\[server\]|\[server " "$LOG_DIR/output_server_0.log" 2>/dev/null || true
echo ""
echo "--- Server (player 1) ---"
grep -E "\[server\]|\[server " "$LOG_DIR/output_server_1.log" 2>/dev/null || true
echo ""
echo "--- Client ---"
grep -E "\[client\]|\[client " "$LOG_DIR/output_client.log" 2>/dev/null || true
echo ""
echo "Full logs in: $LOG_DIR/"

# Surface the asymmetric ratchet time (inside SetupReceiver) from the server log.
grep -h "asymmetric key setup" "$LOG_DIR/output_server_0.log" 2>/dev/null \
    | sed 's/^/[asymmetric ratchet] /' || true

SUMMARY_LOG="$LOG_DIR/output_phase_time_recv.log"
awk '
/^# \[server\] offline phase time: [0-9.eE+-]+ seconds$/ {
    offline += $(NF - 1)
}
/^# \[server offline\] symmetric ratchet preprocessing time: [0-9.eE+-]+ seconds$/ {
    sym_preprocess += $(NF - 1)
}
/^# \[server\] SetupReceiver time: [0-9.eE+-]+ seconds$/ {
    setup_receiver += $(NF - 1)
}
/^# \[setup receiver\] asymmetric key setup time: [0-9.eE+-]+ seconds$/ {
    asym_ratchet += $(NF - 1)
}
/^# \[server\] recv_message \(SRatchet_recv \+ Decrypt\) time: [0-9.eE+-]+ seconds$/ {
    recvmsg += $(NF - 1)
    run_count++
}
END {
    online = setup_receiver + recvmsg
    total = offline + online
    printf("phase-time-recv runs: %d\n", run_count)
    printf("offline time: %.6f seconds\n", offline)
    if (sym_preprocess > 0)
        printf("  symmetric ratchet preprocessing time: %.6f seconds\n", sym_preprocess)
    printf("online time: %.6f seconds\n", online)
    printf("  setup receiver time: %.6f seconds\n", setup_receiver)
    printf("    asymmetric ratchet time: %.6f seconds\n", asym_ratchet)
    printf("  recvmsg time: %.6f seconds\n", recvmsg)
    printf("total time: %.6f seconds\n", total)
}
' "$LOG_DIR/output_server_0.log" | tee "$SUMMARY_LOG"

if ((client_status != 0)); then
    echo "ERROR: client exited with status $client_status"
    exit "$client_status"
fi
if ((server_status != 0)); then
    echo "ERROR: server exited with status $server_status"
    exit "$server_status"
fi

echo "All phases completed successfully."
