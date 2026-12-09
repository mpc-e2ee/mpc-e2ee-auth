# MPC-E2EE

## 1. Environment Setup (Requirements: Ubuntu 22.04, GCC 11)

```bash
sudo apt-get install automake build-essential clang cmake git libgmp-dev libntl-dev libsodium-dev libssl-dev libtool python3
curl https://raw.githubusercontent.com/emp-toolkit/emp-readme/v0.3.x/scripts/install.py -O
python3 install.py --deps --tool --ot --sh2pc --ag2pc --agmpc --zk
sudo ldconfig
```

## 2. Build and Run

```bash
sudo Scripts/setup-ssl.sh 4
sudo Scripts/setup-clients.sh 4
make setup
./run_signal.sh
```

## 3. Experiments

```bash
./run_all_lan.sh
./run_all_wan2.sh # WAN setting used in the paper
./run_all_no_benchmark_wan3.sh # WAN2 setting used in the paper
./run_all_no_benchmark_wan4.sh # WAN3 setting used in the paper
```