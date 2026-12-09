#!/usr/bin/env bash

set -euo pipefail

HERE=$(cd "$(dirname "$0")"; pwd)
SPDZROOT=$HERE/..

ROUNDS=${1:-1}
PROGRAM=signal_shamir_bmr_bench

cd "$SPDZROOT"

env -u DEBUG make -j"${JOBS:-4}" shamir-bmr-party.x signal-ec-inputs.x
./signal-ec-inputs.x "Programs/Source/signal_ec_inputs.py"
python3 compile.py -B 256 -G "Programs/Source/${PROGRAM}.py" "$ROUNDS"

PLAYERS=3 BENCH=1 "$HERE/shamir-bmr.sh" "${PROGRAM}-${ROUNDS}"
