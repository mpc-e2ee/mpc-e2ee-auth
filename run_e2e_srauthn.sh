#!/usr/bin/env bash

if [ -z "${BASH_VERSION:-}" ]; then
    exec bash "$0" "$@"
fi

set -euo pipefail

HERE=$(cd "$(dirname "$0")"; pwd)

# Mirror this script's entire output to its own log file under $LOG_ROOT
LOG_ROOT="${LOG_ROOT:-$HERE/logs}"
SCRIPT_NAME=$(basename "$0" .sh)
SCRIPT_OUTPUT_LOG="$LOG_ROOT/$SCRIPT_NAME.log"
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
        DEFAULT_TARGET=signal-srauthn-ag2pc
        SERVER_BIN=signal-srauthn-ag2pc-server-party.x
        CLIENT_BIN=signal-srauthn-client-party.x
        ;;
    *)
        echo "unsupported SIGNAL_BACKEND: $SIGNAL_BACKEND (only ag2pc is supported; the semi-honest backend was removed)" >&2
        exit 2
        ;;
esac
TARGET=${1:-$DEFAULT_TARGET}
JOBS=${JOBS:-10}
RUNS=${RUNS:-3}
LOG_DIR=${LOG_DIR:-$LOG_ROOT}
SERVER_START_DELAY=${SERVER_START_DELAY:-0}

cd "$SPDZROOT"
mkdir -p "$LOG_DIR"

SERVER_1_LOG="$LOG_DIR/output_e2e_srauthn_server_1.log"
SERVER_2_LOG="$LOG_DIR/output_e2e_srauthn_server_2.log"
SERVER_3_LOG="$LOG_DIR/output_e2e_srauthn_server_3.log"
CLIENT_LOG="$LOG_DIR/output_e2e_srauthn_client.log"
SUMMARY_LOG="$LOG_DIR/output_e2e_srauthn.log"

: > "$SERVER_1_LOG"
: > "$SERVER_2_LOG"
: > "$SERVER_3_LOG"
: > "$CLIENT_LOG"
: > "$SUMMARY_LOG"

env -u DEBUG make -j"$JOBS" "$TARGET"

pids=()
cleanup() {
    if ((${#pids[@]} > 0)); then
        kill "${pids[@]}" 2>/dev/null || true
    fi
}
trap cleanup EXIT INT TERM

run_once() {
    local run_id=$1
    local client_status=0
    local server_status=0

    printf '\n===== run %s =====\n' "$run_id" >> "$SERVER_1_LOG"
    printf '\n===== run %s =====\n' "$run_id" >> "$SERVER_2_LOG"
    printf '\n===== run %s =====\n' "$run_id" >> "$SERVER_3_LOG"
    printf '\n===== run %s =====\n' "$run_id" >> "$CLIENT_LOG"

    pids=()
    ./"$SERVER_BIN" 0 >> "$SERVER_1_LOG" 2>&1 &
    pids+=("$!")

    ./"$SERVER_BIN" 1 >> "$SERVER_2_LOG" 2>&1 &
    pids+=("$!")

    ./"$SERVER_BIN" 2 >> "$SERVER_3_LOG" 2>&1 &
    pids+=("$!")

    sleep "$SERVER_START_DELAY"

    set +e
    ./"$CLIENT_BIN" >> "$CLIENT_LOG" 2>&1
    client_status=$?

    for pid in "${pids[@]}"; do
        wait "$pid" || server_status=$?
    done
    set -e

    pids=()

    if ((client_status != 0)); then
        return "$client_status"
    fi
    return "$server_status"
}

for run_id in $(seq 1 "$RUNS"); do
    run_once "$run_id"
done

trap - EXIT INT TERM

awk '
/^===== run [0-9]+ =====$/ {
    run = $3 + 0
    runs[run] = 1
}

/^\[offline time\] [0-9.eE+-]+ seconds$/ {
    offline_by_run[run] += $3
    offline_count++
}

/^\[online time\] [0-9.eE+-]+ seconds$/ {
    online_by_run[run] += $3
    online_count++
}

/^\[session setup time\] [0-9.eE+-]+ seconds$/ {
    session_setup_by_run[run] += $(NF - 1)
    session_setup_count++
}

/^\[commitment time\] [0-9.eE+-]+ seconds$/ {
    commitment_by_run[run] += $(NF - 1)
    commitment_count++
}

/^\[sendmsg time\] [0-9.eE+-]+ seconds$/ {
    sendmsg_by_run[run] += $(NF - 1)
    sendmsg_count++
}

/^\[total time\] [0-9.eE+-]+ seconds$/ {
    total_by_run[run] += $3
    total_count++
}

END {
    for (run_id in runs) {
        if (total_by_run[run_id] > 0) {
            offline_sum += offline_by_run[run_id]
            online_sum += online_by_run[run_id]
            session_setup_sum += session_setup_by_run[run_id]
            commitment_sum += commitment_by_run[run_id]
            sendmsg_sum += sendmsg_by_run[run_id]
            total_sum += total_by_run[run_id]
            estimated_count++
        }
    }

    printf("e2e SRAuthn runs: %d\n", estimated_count)
    printf("offline time: %.6f seconds\n", offline_sum)
    printf("online time: %.6f seconds\n", online_sum)
    printf("  session setup time: %.6f seconds\n", session_setup_sum)
    printf("  commitment time: %.6f seconds\n", commitment_sum)
    printf("  sendmsg time: %.6f seconds\n", sendmsg_sum)
    printf("total time: %.6f seconds\n", total_sum)
    diff = offline_sum + online_sum - total_sum
    if (diff < 0) diff = -diff
    if (diff > 1e-3)
        printf("WARNING: offline + online != total (diff %.6f seconds)\n", diff)
    else
        printf("check: offline + online = total OK\n")
}
' "$SERVER_1_LOG" | tee "$SUMMARY_LOG"
