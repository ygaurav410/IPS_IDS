#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 1 ]]; then
    echo "Usage: $0 <interface> [packet-count]"
    exit 1
fi

INTERFACE_NAME="$1"
PACKET_COUNT="${2:-25}"

echo "[*] Starting capture smoke test on ${INTERFACE_NAME}"
sudo ./build/nids_sensor --interface "${INTERFACE_NAME}" --filter "tcp or udp or icmp" --count "${PACKET_COUNT}"

echo
echo "[*] Recent log lines:"
tail -n 20 logs/nids-events.jsonl || true
