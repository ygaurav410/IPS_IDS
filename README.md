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
- Snort-inspired signature rule parser
- Signature detection over parsed headers and payload content
- Anomaly detection for TCP SYN port scans and traffic spikes
- Composite detection pipeline so signatures and anomalies run together
- Smoke tests for parser, logger, rule parsing, and signature matching
- Multi-page operational dashboard for overview, alerts, traffic, and control

Planned next:

1. Safe prevention integration with `iptables`/`nftables`
2. Multithreaded capture-to-analysis pipeline
3. Flow tracking and stateful inspection
4. Live telemetry/control bridge for the dashboard
5. Authentication and operator-safe command execution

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
sudo ./build/nids_sensor --interface eth0 --rules rules/local.rules --filter "tcp or udp or icmp" --count 200
```

Useful options:

- `--interface`, `-i`: capture interface, required
- `--filter`, `-f`: BPF filter passed to `libpcap`
- `--output`, `-o`: JSONL log file path
- `--rules`: signature rule file path
- `--count`, `-c`: stop after `N` packets
- `--timeout-ms`: pcap read timeout
- `--snaplen`: snapshot length
- `--buffer-size`: capture buffer size in bytes
- `--no-promisc`: disable promiscuous mode
- `--quiet`: disable stdout mirroring
- `--no-signatures`: disable signature detection

Logs are written to `logs/nids-events.jsonl` by default.

For a Linux VM-specific bring-up path, see [docs/linux-bringup.md](docs/linux-bringup.md).
For dashboard design and control-bridge planning, see [docs/dashboard-architecture.md](docs/dashboard-architecture.md).

## Dashboard

The repo now includes a lightweight multi-page operator dashboard under `dashboard/`.

Pages:

- `dashboard/index.html`: overview
- `dashboard/alerts.html`: alert triage
- `dashboard/traffic.html`: traffic context
- `dashboard/control.html`: capture profile builder and future control bridge surface

Run it locally:

```bash
chmod +x scripts/serve_dashboard.sh
./scripts/serve_dashboard.sh 8080
```

Then open:

```text
http://127.0.0.1:8080
```

The dashboard works today by importing a real `logs/nids-events.jsonl` file from the browser. That makes it immediately usable for demos, triage, and operator review without waiting for the live backend bridge.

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
dashboard/      Multi-page operator dashboard
rules/          Future rule files
tests/          Parser and module smoke tests
```

## Design Notes

- Capture is isolated behind `ICaptureSource` so we can later swap in AF_PACKET, PF_RING, or replay sources without rewriting downstream code.
- Parsing is pure and synchronous today, which makes it easy to unit test with crafted byte streams.
- Detection logic is not hardcoded into the pipeline. The pipeline depends only on `IDetectionEngine`, `IDecisionEngine`, and `IPreventionController`.
- Prevention is fail-safe by default. The current controller is a no-op to keep Phase 1 safe.

## Signature Rules

The current rule engine supports a focused Snort-inspired subset:

```text
alert <protocol> <src_ip> <src_port> <direction> <dst_ip> <dst_port> (msg:"..."; sid:<id>; rev:<n>; severity:<level>; itype:<0-255>; icode:<0-255>; content:"...";)
```

Supported values:

- Protocols: `any`, `ip`, `tcp`, `udp`, `icmp`
- Direction: `->`, `<>`
- Address matchers: `any` or exact IPv4
- Port matchers: `any` or exact numeric port
- Options: `msg`, `sid`, `rev`, `severity`, `itype`, `icode`, `content`

`content` supports ASCII strings and hex blocks such as `|08 00|` or `|90 90|`.

## Anomaly Detection

The current anomaly engine adds two safety-first detectors:

- TCP SYN port scan detection: one source touches many unique destination ports within a short window
- Traffic spike detection: one source emits many packets within a short window

Useful runtime controls:

- `--no-anomalies`
- `--port-scan-threshold <n>`
- `--port-scan-window-ms <ms>`
- `--traffic-spike-threshold <n>`
- `--traffic-spike-window-ms <ms>`
- `--anomaly-cooldown-ms <ms>`

The deeper breakdown is in [docs/architecture.md](docs/architecture.md).
