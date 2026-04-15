#!/usr/bin/env bash
set -euo pipefail

echo "[*] Installing Linux build dependencies"
sudo apt-get update
sudo apt-get install -y build-essential cmake libpcap-dev iproute2 tcpdump nmap netcat-openbsd

echo "[*] Building project"
cmake -S . -B build
cmake --build build

echo "[*] Running tests"
ctest --test-dir build --output-on-failure

echo
echo "[+] Bootstrap complete"
echo "[+] Next step: sudo ./build/nids_sensor --interface <iface> --filter \"tcp or udp or icmp\" --count 25"
