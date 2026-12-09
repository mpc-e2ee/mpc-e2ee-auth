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
        DEFAULT_TARGET=signal-ag2pc
        SERVER_BIN=signal-server-ag2pc-test-party.x
        ;;
    *)
        echo "unsupported SIGNAL_BACKEND: $SIGNAL_BACKEND (only ag2pc is supported; the semi-honest backend was removed)" >&2
        exit 2
        ;;
esac
TARGET=${1:-$DEFAULT_TARGET}
JOBS=${JOBS:-10}
LOG_DIR=${LOG_DIR:-$LOG_ROOT}
# The external client connection code retries while the server listeners are
# coming up, so a fixed sleep only adds idle time to the measured end-to-end
# latency.  Keep the override for slow environments, but do not wait by
# default.
SERVER_START_DELAY=${SERVER_START_DELAY:-0}
CLIENT_TIMEOUT=${CLIENT_TIMEOUT:-300}
SERVER_TIMEOUT=${SERVER_TIMEOUT:-360}
MAX_ROUNDS=${MAX_ROUNDS:-3}
# One entry per robust round: main1,main2,backup.
ROLE_ORDER=${ROLE_ORDER:-"0,1,2 0,2,1 1,2,0"}

cd "$SPDZROOT"

mkdir -p "$LOG_DIR"

# Generate AES-256 decrypt circuit if missing (required by ag2pc backend)
AES_DEC_CIRCUIT="Programs/Circuits/aes_256_decrypt.txt"
if [ ! -f "$AES_DEC_CIRCUIT" ]; then
    echo "Generating $AES_DEC_CIRCUIT ..."
    mkdir -p Programs/Circuits
    python3 Scripts/generate_aes256_decrypt_bristol.py "$AES_DEC_CIRCUIT"
fi

env -u DEBUG make -j"$JOBS" "$TARGET"

pids=()
cleanup() {
    if ((${#pids[@]} > 0)); then
        kill "${pids[@]}" 2>/dev/null || true
    fi
}
trap cleanup EXIT INT TERM

TIMING_LOG="$LOG_DIR/output_signal_timing.log"
: > "$TIMING_LOG"
round=0
protocol_status=1
successful_role=""

for role in $ROLE_ORDER; do
    round=$((round + 1))
    if ((round > MAX_ROUNDS)); then
        break
    fi

    IFS=, read -r main1 main2 backup <<< "$role"
    if [[ ! "$main1$main2$backup" =~ ^[0-2]{3}$ ]] ||
       [[ "$main1" == "$main2" || "$main1" == "$backup" || "$main2" == "$backup" ]]; then
        echo "invalid role entry: $role" >&2
        exit 2
    fi

    echo "[robust round $round] mains=($main1,$main2) backup=$backup"
    pids=()
    round_logs=()
    for server_id in 0 1 2; do
        log="$LOG_DIR/output_signal_round_${round}_server_$((server_id + 1)).log"
        round_logs+=("$log")
        timeout --signal=TERM --kill-after=10 "$SERVER_TIMEOUT" \
            ./"$SERVER_BIN" "$server_id" > "$log" 2>&1 &
        pids+=("$!")
    done

    sleep "$SERVER_START_DELAY"
    client_log="$LOG_DIR/output_signal_round_${round}_client.log"
    set +e
    timeout --signal=TERM --kill-after=10 "$CLIENT_TIMEOUT" \
        ./signal-client-test-party.x "$main1" "$main2" "$backup" \
        > "$client_log" 2>&1
    client_status=$?
    if ((client_status != 0)); then
        kill "${pids[@]}" 2>/dev/null || true
    fi

    accept_count=0
    server_status=0
    for pid in "${pids[@]}"; do
        wait "$pid"
        status=$?
        if ((status == 0)); then
            accept_count=$((accept_count + 1))
        elif ((server_status == 0)); then
            server_status=$status
        fi
    done
    set -e
    pids=()

    primary=$main1
    if ((main2 < primary)); then primary=$main2; fi
    cat "${round_logs[$primary]}" >> "$TIMING_LOG"
    for server_id in 0 1 2; do
        cp "${round_logs[$server_id]}" \
            "$LOG_DIR/output_signal_server_$((server_id + 1)).log"
    done
    cp "$client_log" "$LOG_DIR/output_signal_client.log"

    if ((client_status == 0 && accept_count >= 2)); then
        protocol_status=0
        successful_role="$role"
        echo "[robust round $round] accepted by $accept_count servers"
        break
    fi
    echo "[robust round $round] failed (client=$client_status, accepts=$accept_count); rotating roles"
done

trap - EXIT INT TERM

SUMMARY_LOG="$LOG_DIR/output_signal.log"
awk '
/^\[offline time\] [0-9.eE+-]+ seconds$/ {
    offline += $3
    offline_count++
}
/^\[online time\] [0-9.eE+-]+ seconds$/ {
    online += $3
    online_count++
}
/^\[session setup time\] [0-9.eE+-]+ seconds$/ {
    session_setup += $(NF - 1)
    session_setup_count++
}
/^\[setup sender time\] [0-9.eE+-]+ seconds$/ {
    setup_sender += $(NF - 1)
    setup_sender_count++
}
/^\[auth prf time\] [0-9.eE+-]+ seconds$/ {
    auth_prf += $(NF - 1)
    auth_prf_count++
}
/^\[sendmsg time\] [0-9.eE+-]+ seconds$/ {
    sendmsg += $(NF - 1)
    sendmsg_count++
}
/^\[sratchet time\] [0-9.eE+-]+ seconds$/ {
    sratchet += $(NF - 1)
    sratchet_count++
}
/^\[setup encrypt time\] [0-9.eE+-]+ seconds$/ {
    setup_encrypt += $(NF - 1)
    setup_encrypt_count++
}
/^\[total time\] [0-9.eE+-]+ seconds$/ {
    total += $3
    total_count++
}
END {
    printf("signal runs: %d\n", total_count)
    printf("offline time: %.6f seconds\n", offline)
    printf("online time: %.6f seconds\n", online)
    printf("  session setup time: %.6f seconds\n", session_setup)
    printf("    setup sender time: %.6f seconds\n", setup_sender)
    printf("  auth prf time: %.6f seconds\n", auth_prf)
    printf("  sendmsg time: %.6f seconds\n", sendmsg)
    printf("    sratchet time: %.6f seconds\n", sratchet)
    printf("    setup encrypt time: %.6f seconds\n", setup_encrypt)
    printf("total time: %.6f seconds\n", total)
    diff = offline + online - total
    if (diff < 0) diff = -diff
    if (diff > 1e-3)
        printf("WARNING: offline + online != total (diff %.6f seconds)\n", diff)
    else
        printf("check: offline + online = total OK\n")
}
' "$TIMING_LOG" | tee "$SUMMARY_LOG"

printf "robust rounds attempted: %d\n" "$round" | tee -a "$SUMMARY_LOG"
if [[ -n "$successful_role" ]]; then
    printf "successful role: %s\n" "$successful_role" | tee -a "$SUMMARY_LOG"
fi

exit "$protocol_status"
