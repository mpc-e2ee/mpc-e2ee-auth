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

SPDZROOT=$HERE
PORT=${PORT:-24000}
JOBS=${JOBS:-4}
RUNS=${RUNS:-1}
LOG_DIR=${LOG_DIR:-$LOG_ROOT/benchmark-agmpc}
RUN_GAP=${RUN_GAP:-1}

cd "$SPDZROOT"
mkdir -p "$LOG_DIR"

if [ ! -f /usr/local/include/emp-agmpc/emp-agmpc.h ]; then
    echo "ERROR: emp-agmpc headers are not installed under /usr/local/include" >&2
    exit 1
fi

PARTY_1_LOG="$LOG_DIR/output_benchmark_agmpc_party_1.log"
PARTY_2_LOG="$LOG_DIR/output_benchmark_agmpc_party_2.log"
PARTY_3_LOG="$LOG_DIR/output_benchmark_agmpc_party_3.log"
CLIENT_LOG="$LOG_DIR/output_benchmark_agmpc_client.log"
SUMMARY_LOG="$LOG_DIR/output_benchmark_agmpc.log"

: > "$PARTY_1_LOG"
: > "$PARTY_2_LOG"
: > "$PARTY_3_LOG"
: > "$CLIENT_LOG"
: > "$SUMMARY_LOG"

echo "Building the folklore three-party MASCOT + authenticated-GC Authn baseline ..."

env -u DEBUG make -j"$JOBS" \
    signal-additive-benchmark-party.x \
    signal-benchmark-agmpc

pids=()

cleanup() {
    if ((${#pids[@]} > 0)); then
        kill "${pids[@]}" 2>/dev/null || true
    fi
}

trap cleanup EXIT INT TERM

run_status=0

for run_id in $(seq 1 "$RUNS"); do
    run_port=$((PORT + (run_id - 1) * 100))
    spdz_port=$((run_port + 1000))

    for log in \
        "$PARTY_1_LOG" \
        "$PARTY_2_LOG" \
        "$PARTY_3_LOG" \
        "$CLIENT_LOG"
    do
        printf '\n===== run %s port %s =====\n' \
            "$run_id" "$run_port" >> "$log"
    done

    # Every run starts with fresh MP-SPDZ server material and Pi^ECTF shares.
    # The fourth argument selects the hybrid mode, so the same processes
    # continue directly into AGMPC with in-memory values.
    pids=()

    ./signal-additive-benchmark-party.x \
        0 3 "$spdz_port" "$run_port" \
        >> "$PARTY_1_LOG" 2>&1 &
    pids+=("$!")

    ./signal-additive-benchmark-party.x \
        1 3 "$spdz_port" "$run_port" \
        >> "$PARTY_2_LOG" 2>&1 &
    pids+=("$!")

    ./signal-additive-benchmark-party.x \
        2 3 "$spdz_port" "$run_port" \
        >> "$PARTY_3_LOG" 2>&1 &
    pids+=("$!")

    set +e

    ./signal-agmpc-benchmark-client.x "$run_port" \
        >> "$CLIENT_LOG" 2>&1
    client_status=$?

    if ((client_status != 0)); then
        kill "${pids[@]}" 2>/dev/null || true

        if ((run_status == 0)); then
            run_status=$client_status
        fi
    fi

    for pid in "${pids[@]}"; do
        wait "$pid"
        status=$?

        if ((status != 0 && run_status == 0)); then
            run_status=$status
        fi
    done

    set -e
    pids=()

    if ((run_id < RUNS)); then
        sleep "$RUN_GAP"
    fi
done

trap - EXIT INT TERM

benchmark_status=$run_status


###############################################################################
# Validate benchmark output
###############################################################################

protocol_count=$(
    grep -Fxc \
        '[protocol] EMP-AGMPC CMPC (n=3)' \
        "$PARTY_1_LOG" || true
)

verification_count=$(
    grep -Fxc \
        'server->client verification ok' \
        "$PARTY_1_LOG" || true
)

authn_count=$(
    grep -Fxc \
        'three-server Authn credential verification ok' \
        "$PARTY_1_LOG" || true
)

client_count=$(
    grep -Fxc \
        'client Authn verification ok' \
        "$CLIENT_LOG" || true
)

sharing_count=$(
    grep -Fxc \
        '[input sharing] 3-party additive (all 3 parties online)' \
        "$PARTY_1_LOG" || true
)

ectf_count=$(
    grep -Fxc \
        '[Pi^ECTF] in-memory MP-SPDZ additive shares consumed' \
        "$PARTY_1_LOG" || true
)

ectf_generation_count=$(
    grep -Fxc \
        '[Pi^ECTF in-memory] fresh additive shares ready' \
        "$PARTY_1_LOG" || true
)

registration_count=$(
    grep -Fxc \
        '[offline server Edwards prekey signature verified]' \
        "$PARTY_1_LOG" || true
)


if ((protocol_count != RUNS)); then
    echo \
        "ERROR: expected $RUNS AGMPC protocol records, got $protocol_count" \
        >&2
    benchmark_status=1
fi

if ((authn_count != RUNS)); then
    echo \
        "ERROR: expected $RUNS complete server Authn records, got $authn_count" \
        >&2
    benchmark_status=1
fi

if ((client_count != RUNS)); then
    echo \
        "ERROR: expected $RUNS successful client Authn records, got $client_count" \
        >&2
    benchmark_status=1
fi

if ((verification_count != RUNS)); then
    echo \
        "ERROR: expected $RUNS successful verifications, got $verification_count" \
        >&2
    benchmark_status=1
fi

if ((sharing_count != RUNS)); then
    echo \
        "ERROR: expected $RUNS 3-party additive input records, got $sharing_count" \
        >&2
    benchmark_status=1
fi

if ((ectf_count != RUNS)); then
    echo \
        "ERROR: expected $RUNS in-memory MP-SPDZ Pi^ECTF inputs, got $ectf_count" \
        >&2
    benchmark_status=1
fi

if ((ectf_generation_count != RUNS)); then
    echo \
        "ERROR: expected $RUNS fresh MP-SPDZ Pi^ECTF share generations, got $ectf_generation_count" \
        >&2
    benchmark_status=1
fi

if ((registration_count != RUNS)); then
    echo \
        "ERROR: expected $RUNS verified server prekey registrations, got $registration_count" \
        >&2
    benchmark_status=1
fi


###############################################################################
# Verify every server checked its Authn credential
###############################################################################

for party_number in 1 2 3; do
    server_id=$((party_number - 1))

    party_log_var="PARTY_${party_number}_LOG"
    party_log=${!party_log_var}

    credential_count=$(
        grep -Fxc \
            "# Authentication PRF verified successfully for server $server_id" \
            "$party_log" || true
    )

    if ((credential_count != RUNS)); then
        echo \
            "ERROR: server $server_id verified $credential_count/$RUNS credentials" \
            >&2
        benchmark_status=1
    fi
done


###############################################################################
# Search logs for failures
###############################################################################

if grep -Eqi \
    'verification failed|cheat|error:' \
    "$PARTY_1_LOG" \
    "$PARTY_2_LOG" \
    "$PARTY_3_LOG" \
    "$CLIENT_LOG"
then
    echo \
        "ERROR: AGMPC party log reports a failure; see $LOG_DIR" \
        >&2
    benchmark_status=1
fi


###############################################################################
# Generate benchmark summary
###############################################################################

awk '
/^\[protocol\] EMP-AGMPC CMPC \(n=3\)$/ {
    protocol++
}

/^server->client verification ok$/ {
    verified++
}

/^\[offline server Edwards prekey signature verified\]$/ {
    registrations++
}

/^\[offline time\] [0-9.eE+-]+ seconds$/ {
    offline += $3
    runs++
    next
}

/^\[ectf offline time\] [0-9.eE+-]+ seconds$/ {
    ectf_offline += $4
    next
}

/^\[ectf online time\] [0-9.eE+-]+ seconds$/ {
    ectf_online += $4
    next
}

/^\[ectf total time\] [0-9.eE+-]+ seconds$/ {
    ectf_total += $4
    next
}

/^\[online time\] [0-9.eE+-]+ seconds$/ {
    online += $3
    next
}

/^\[session setup time\] [0-9.eE+-]+ seconds$/ {
    session_setup += $(NF - 1)
    next
}

/^\[setup sender time\] [0-9.eE+-]+ seconds$/ {
    setup_sender += $(NF - 1)
    next
}

/^\[auth prf time\] [0-9.eE+-]+ seconds$/ {
    auth_prf += $(NF - 1)
    next
}

/^\[sendmsg time\] [0-9.eE+-]+ seconds$/ {
    sendmsg += $(NF - 1)
    next
}

/^\[sratchet time\] [0-9.eE+-]+ seconds$/ {
    sratchet += $(NF - 1)
    next
}

/^\[setup encrypt time\] [0-9.eE+-]+ seconds$/ {
    setup_encrypt += $(NF - 1)
    next
}

/^\[total time\] [0-9.eE+-]+ seconds$/ {
    total += $3
    next
}

/^\[total communication\] [0-9]+ bytes$/ {
    communication += $3
    next
}

END {
    printf("AGMPC benchmark runs: %d\n", runs)
    printf("protocol: EMP-AGMPC CMPC (n=3)\n")
    printf("input sharing: 3-party additive (all 3 parties online)\n")
    printf("workflow: non-robust three-server Authn baseline with separate client\n")
    printf("message: sid || id || nonce_c || r\n")
    printf("credential: PRF_r(nonce_c || j), j in {1,2,3}\n")
    printf("circuit scope: HKDF init + ARatchet step 1 + one 3-output PRF + HKDF_M + AES-CBC/HMAC\n")
    printf("Pi^ECTF: MP-SPDZ malicious additive Mascot (n=3)\n")
    printf("share lifecycle: freshly generated per run, passed in memory only\n")
    printf("server prekey registrations verified: %d\n", registrations)
    printf("verified runs: %d\n", verified)

    printf("offline time: %.6f seconds\n", offline + ectf_offline)
    printf("  MP-SPDZ Pi^ECTF offline: %.6f seconds\n", ectf_offline)

    printf("online time: %.6f seconds\n", online + ectf_online)
    printf("  session setup time: %.6f seconds\n", session_setup + ectf_online)
    printf("    setup sender time: %.6f seconds\n", setup_sender)
    printf("    MP-SPDZ Pi^ECTF online: %.6f seconds\n", ectf_online)

    printf("  auth prf time: %.6f seconds\n", auth_prf)
    printf("  sendmsg time: %.6f seconds\n", sendmsg)
    printf("    sratchet time: %.6f seconds\n", sratchet)
    printf("    setup encrypt time: %.6f seconds\n", setup_encrypt)

    printf("total time: %.6f seconds\n", total + ectf_total)

    printf("AGMPC communication: %.0f bytes\n", communication)

    diff = offline + ectf_offline + online + ectf_online - total - ectf_total

    if (diff < 0)
        diff = -diff

    if (diff > 1e-3)
        printf("WARNING: complete offline + online != total (diff %.6f seconds)\n", diff)
    else
        printf("check: complete offline + online = total OK\n")
}
' "$PARTY_1_LOG" | tee "$SUMMARY_LOG"

if ((run_status != 0)); then
    echo \
        "one or more AGMPC parties exited with status $run_status" \
        | tee -a "$SUMMARY_LOG"
fi

echo "party logs: $PARTY_1_LOG, $PARTY_2_LOG, $PARTY_3_LOG"
echo "client log: $CLIENT_LOG"
echo "summary: $SUMMARY_LOG"

exit "$benchmark_status"
