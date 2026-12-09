#!/usr/bin/env bash
# Run party 0 under GDB to get stack trace on crash
set -uo pipefail
cd /home/user/code/signal/decentralized_signal

pkill -f signal-additive-benchmark 2>/dev/null || true
sleep 0.5

SPDZ_PORT=26000
AGMP_PORT=26100

# Start parties 1 and 2 normally
./signal-additive-benchmark-party.x 1 3 "$SPDZ_PORT" "$AGMP_PORT" > /tmp/gdb_p1.log 2>&1 &
P1=$!
./signal-additive-benchmark-party.x 2 3 "$SPDZ_PORT" "$AGMP_PORT" > /tmp/gdb_p2.log 2>&1 &
P2=$!

sleep 0.2

# Run party 0 under GDB in batch mode
gdb -batch -ex "set pagination off" \
    -ex "set print thread-events off" \
    -ex "catch throw" \
    -ex "run 0 3 $SPDZ_PORT $AGMP_PORT" \
    -ex "bt 40" \
    -ex "continue" \
    -ex "bt 40" \
    -ex "quit" \
    ./signal-additive-benchmark-party.x > /tmp/gdb_output.log 2>&1

kill $P1 $P2 2>/dev/null || true
wait $P1 $P2 2>/dev/null || true

echo "=== GDB Output ==="
cat /tmp/gdb_output.log
