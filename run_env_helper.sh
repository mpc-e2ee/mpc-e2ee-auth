#!/usr/bin/env bash
#
# Shared network-environment runner. Every run_<family>_<env>.sh entry script
# is now a thin wrapper that exports a few variables and execs this helper,
# which centralizes the netem boilerplate that used to be copy-pasted across
# ~20 wrapper scripts.
#
# Contract (all passed via environment):
#   MIRROR_NAME   basename used for this run's mirror log under logs/
#                 (normally the calling wrapper's own name)
#   MODE          "host" = shape the host loopback via sudo tc (standard lan)
#                 "ns"   = shape an isolated loopback in a user/net namespace
#                          via unshare (standard wan* and every benchmark run)
#   RUN_DELAY     netem delay, e.g. 4ms / 20ms / 50ms   (default per MODE/ENV)
#   RUN_RATE      netem rate  (default 1gbit)
#   RUN_LIMIT     netem limit (default 100000)
#   LOG_DIR       optional override for the base script's per-party log dir;
#                 by default each base script writes under $LOG_ROOT
#   BASE          absolute path of the base script to run under the shaped net
#
# Any remaining arguments are forwarded to BASE.

if [ -z "${BASH_VERSION:-}" ]; then
    exec bash "$0" "$@"
fi

set -euo pipefail

HERE=$(cd "$(dirname "$0")"; pwd)

: "${MIRROR_NAME:?MIRROR_NAME is required}"
: "${MODE:?MODE is required (host|ns)}"
: "${BASE:?BASE is required}"
ENV="${ENV:-lan}"

case "$MODE" in
    host) RUN_DELAY="${RUN_DELAY:-2ms}" ;;
    ns)   RUN_DELAY="${RUN_DELAY:-20ms}" ;;
    *) echo "run_env_helper: unknown MODE '$MODE' (want host|ns)" >&2; exit 1 ;;
esac
RUN_RATE="${RUN_RATE:-1gbit}"
RUN_LIMIT="${RUN_LIMIT:-100000}"
RUN_QDISC_MODE="${RUN_QDISC_MODE:-combined}"
RUN_BURST="${RUN_BURST:-1mb}"
# Root directory for every log this helper and the base scripts produce.
# The run_all_* suites point it at logs/exp_<env>; standalone runs keep logs/.
# LOG_DIR is left to each base script's own default (relative to LOG_ROOT);
# callers may still override it explicitly.
LOG_ROOT="${LOG_ROOT:-$HERE/logs}"
export LOG_ROOT

# Mirror this run's entire output to <LOG_ROOT>/<MIRROR_NAME>.log
SCRIPT_OUTPUT_LOG="$LOG_ROOT/${MIRROR_NAME%.sh}.log"
mkdir -p "$LOG_ROOT"
: > "$SCRIPT_OUTPUT_LOG"
exec > >(tee -a "$SCRIPT_OUTPUT_LOG") 2>&1

# TCP round-trip probe used to confirm the shaping actually took effect.
# (ICMP ping bypasses loopback0 on WSL2, so we measure a real TCP RTT.)
read -r -d '' RTT_PY <<'PYEOF' || true
import socket, threading, time
srv = socket.socket()
srv.bind(("127.0.0.1", 0))
srv.listen(1)
port = srv.getsockname()[1]
def echo():
    c, _ = srv.accept()
    while True:
        d = c.recv(1)
        if not d:
            break
        c.sendall(d)
threading.Thread(target=echo, daemon=True).start()
s = socket.create_connection(("127.0.0.1", port))
s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
s.sendall(b"x"); s.recv(1)
n, t0 = 3, time.monotonic()
for _ in range(n):
    s.sendall(b"x"); s.recv(1)
print("measured TCP RTT: %.1f ms" % ((time.monotonic() - t0) / n * 1000))
PYEOF

if [ "$MODE" = "host" ]; then
    # WSL2 mirrored networking routes 127.0.0.1 TCP via loopback0 instead of lo,
    # so apply the rule to every loopback-like interface present.
    NET_IFACES="lo"
    [ -d /sys/class/net/loopback0 ] && NET_IFACES="lo loopback0"

    restore_ifaces() {
        echo "Removing netem rules ..."
        for dev in $NET_IFACES; do
            sudo tc qdisc del dev "$dev" root 2>/dev/null || true
        done
    }
    trap restore_ifaces EXIT INT TERM

    echo "Applying host setting: delay $RUN_DELAY (RTT ~2x), rate $RUN_RATE on: $NET_IFACES"
    for dev in $NET_IFACES; do
        sudo tc qdisc replace dev "$dev" root netem delay "$RUN_DELAY" rate "$RUN_RATE" limit "$RUN_LIMIT"
        tc qdisc show dev "$dev"
    done

    echo "Verifying loopback TCP RTT ..."
    python3 -c "$RTT_PY"

    exec "$BASE" "$@"
fi

# MODE == ns: isolated namespace, no sudo. Destroying the namespace also removes
# the netem rule automatically.
if ! command -v unshare >/dev/null || ! command -v tc >/dev/null; then
    echo "$MIRROR_NAME requires unshare and tc" >&2
    exit 1
fi

echo "Applying isolated setting: delay $RUN_DELAY (RTT ~2x), rate $RUN_RATE"
exec unshare --user --map-root-user --net \
    env SIGNAL_RUN_DELAY="$RUN_DELAY" \
        SIGNAL_RUN_RATE="$RUN_RATE" \
        SIGNAL_RUN_LIMIT="$RUN_LIMIT" \
        SIGNAL_RUN_QDISC_MODE="$RUN_QDISC_MODE" \
        SIGNAL_RUN_BURST="$RUN_BURST" \
        SIGNAL_RUN_BASE="$BASE" \
        LOG_DIR="${LOG_DIR-}" \
    bash -c '
set -euo pipefail

ip link set lo up
if [ "$SIGNAL_RUN_QDISC_MODE" = split ]; then
    # WSL loopback offloads interact badly with netem: the same application
    # traffic can be split into radically different packet counts at different
    # delays. Disable them inside this temporary namespace so profiles see the
    # same packets. The namespace teardown restores the host defaults.
    python3 - <<PYOFFLOAD
import ctypes
import socket

SIOCETHTOOL = 0x8946
FEATURES = {
    "tso": (0x1e, 0x1f),
    "gso": (0x23, 0x24),
    "gro": (0x2b, 0x2c),
}

class Value(ctypes.Structure):
    _fields_ = [("cmd", ctypes.c_uint32), ("data", ctypes.c_uint32)]

class IfReq(ctypes.Structure):
    _fields_ = [("name", ctypes.c_char * 16), ("data", ctypes.c_void_p)]

libc = ctypes.CDLL(None, use_errno=True)
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

def feature(cmd, data=0):
    value = Value(cmd, data)
    request = IfReq(b"lo", ctypes.addressof(value))
    if libc.ioctl(sock.fileno(), SIOCETHTOOL, ctypes.byref(request)) != 0:
        error = ctypes.get_errno()
        raise OSError(error, "SIOCETHTOOL")
    return value.data

before = {name: feature(get_cmd) for name, (get_cmd, _) in FEATURES.items()}
for get_cmd, set_cmd in FEATURES.values():
    feature(set_cmd, 0)
after = {name: feature(get_cmd) for name, (get_cmd, _) in FEATURES.items()}
print("loopback offloads before:", before)
print("loopback offloads after: ", after)
PYOFFLOAD

    # Keep bandwidth scheduling identical between profiles and let netem only
    # model propagation delay. This avoids delay-dependent burst behavior from
    # the integrated netem rate limiter during multi-GB AGMPC preprocessing.
    tc qdisc replace dev lo root handle 1: htb default 1
    tc class replace dev lo parent 1: classid 1:1 htb \
        rate "$SIGNAL_RUN_RATE" ceil "$SIGNAL_RUN_RATE" \
        burst "$SIGNAL_RUN_BURST" cburst "$SIGNAL_RUN_BURST" \
        quantum 60000
    tc qdisc replace dev lo parent 1:1 handle 10: netem \
        delay "$SIGNAL_RUN_DELAY" limit "$SIGNAL_RUN_LIMIT"
else
    tc qdisc replace dev lo root netem \
        delay "$SIGNAL_RUN_DELAY" \
        rate "$SIGNAL_RUN_RATE" \
        limit "$SIGNAL_RUN_LIMIT"
fi
tc qdisc show dev lo

echo "Verifying isolated loopback TCP RTT ..."
python3 - <<'"'"'PYEOF'"'"'
import socket, threading, time
srv = socket.socket()
srv.bind(("127.0.0.1", 0))
srv.listen(1)
port = srv.getsockname()[1]
def echo():
    c, _ = srv.accept()
    while True:
        d = c.recv(1)
        if not d:
            break
        c.sendall(d)
threading.Thread(target=echo, daemon=True).start()
s = socket.create_connection(("127.0.0.1", port))
s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
s.sendall(b"x"); s.recv(1)
n, t0 = 3, time.monotonic()
for _ in range(n):
    s.sendall(b"x"); s.recv(1)
print("measured TCP RTT: %.1f ms" % ((time.monotonic() - t0) / n * 1000))
PYEOF

set +e
"$SIGNAL_RUN_BASE" "$@"
run_status=$?
set -e

echo "Final network queue statistics:"
tc -s qdisc show dev lo
if [ "$SIGNAL_RUN_QDISC_MODE" = split ]; then
    tc -s class show dev lo
fi
if command -v nstat >/dev/null; then
    echo "TCP retransmission statistics:"
    nstat -az TcpRetransSegs TcpExtTCPTimeouts \
        TcpExtTCPFastRetrans TcpExtTCPLostRetransmit || true
fi
exit "$run_status"
' bash "$@"
