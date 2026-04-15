# IPS_IDS

High-performance, modular NIDS/IPS foundation in modern C++ with a clean packet pipeline:

`libpcap capture -> parser -> detection -> decision -> prevention -> structured logging`

This first slice is intentionally foundation-heavy. It gives us a real packet capture path, a testable parser, structured JSONL logging, and stable interfaces for the rule engine, anomaly engine, and prevention layer that come next.

## Current Phase

Implemented now:

- Linux-focused `libpcap` capture adapter
- Ethernet + IPv4 + TCP/UDP/ICMP parsing
- Structured JSON-lines packet logging
- Modular interfaces for detection, decision, and prevention
- A smoke test for the parser without requiring live traffic

Planned next:

1. Snort-inspired rule grammar and parser
2. Signature engine over parsed headers and payload
3. Port-scan and threshold anomaly detectors
4. Safe prevention integration with `iptables`/`nftables`
5. Multithreaded capture-to-analysis pipeline

## Build

Linux packages:

```bash
sudo apt-get install build-essential cmake libpcap-dev
```

Build:

```bash
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

## Run

Example:

```bash
sudo ./build/nids_sensor --interface eth0 --filter "tcp or udp or icmp" --count 200
```

Useful options:

- `--interface`, `-i`: capture interface, required
- `--filter`, `-f`: BPF filter passed to `libpcap`
- `--output`, `-o`: JSONL log file path
- `--count`, `-c`: stop after `N` packets
- `--timeout-ms`: pcap read timeout
- `--snaplen`: snapshot length
- `--buffer-size`: capture buffer size in bytes
- `--no-promisc`: disable promiscuous mode
- `--quiet`: disable stdout mirroring

Logs are written to `logs/nids-events.jsonl` by default.

For a Linux VM-specific bring-up path, see [docs/linux-bringup.md](docs/linux-bringup.md).

## Repo Layout

```text
include/nids/
  app/          Composition root and lifecycle
  capture/      Capture source abstraction + libpcap adapter
  config/       Runtime configuration and CLI parsing
  decision/     Alert-to-action policy
  detection/    Signature/anomaly engine interfaces
  logging/      Structured logging
  models/       Packet, alert, and decision models
  parsing/      Protocol decoders
  pipeline/     Capture-to-analysis orchestration
  prevention/   Safe blocking abstraction
src/            Implementations
docs/           Architecture and design notes
rules/          Future rule files
tests/          Parser and module smoke tests
```

## Design Notes

- Capture is isolated behind `ICaptureSource` so we can later swap in AF_PACKET, PF_RING, or replay sources without rewriting downstream code.
- Parsing is pure and synchronous today, which makes it easy to unit test with crafted byte streams.
- Detection logic is not hardcoded into the pipeline. The pipeline depends only on `IDetectionEngine`, `IDecisionEngine`, and `IPreventionController`.
- Prevention is fail-safe by default. The current controller is a no-op to keep Phase 1 safe.

The deeper breakdown is in [docs/architecture.md](docs/architecture.md).
