# Architecture

## End-State Pipeline

```text
+---------------------+
|  Packet Capture     |  libpcap / replay / future AF_PACKET
+----------+----------+
           |
           v
+---------------------+
|  Packet Parsing     |  Ethernet, VLAN, IPv4, TCP/UDP/ICMP
+----------+----------+
           |
           v
+---------------------+
|  Detection Engine   |  Signature + anomaly engines
+----------+----------+
           |
           v
+---------------------+
|  Decision Engine    |  Alert only / candidate block / block
+----------+----------+
           |
           v
+---------------------+
|  Prevention Layer   |  Whitelist + manual/auto firewall actions
+----------+----------+
           |
           v
+---------------------+
| Logging & Telemetry |
+---------------------+
```

## Folder Structure

```text
config/
  runtime.example.conf     Example deployment configuration
docs/
  architecture.md          Architectural intent and module boundaries
include/nids/
  app/
    Application.hpp        Lifecycle and composition root
  capture/
    ICaptureSource.hpp     Capture abstraction
    LibpcapCaptureSource.hpp
  config/
    RuntimeConfig.hpp      Runtime configuration and CLI parser interface
  decision/
    IDecisionEngine.hpp    Decision policy abstraction
    SimpleDecisionEngine.hpp
  detection/
    IDetectionEngine.hpp   Detection abstraction
  logging/
    ILogger.hpp           Structured logger abstraction
    JsonLineLogger.hpp
  models/
    Packet.hpp            Packet metadata and decoded protocol models
    Signal.hpp            Alert and decision models
  parsing/
    PacketParser.hpp      Pure parser interface + implementation
  pipeline/
    IPacketSink.hpp       Boundary from capture into processing
    PacketPipeline.hpp
  prevention/
    IPreventionController.hpp
    NoopPreventionController.hpp
src/
  app/                    Composition root implementation
  capture/                libpcap adapter
  config/                 CLI parsing
  decision/               Safety-first decision logic
  logging/                JSONL serializer
  parsing/                Protocol decoders
  pipeline/               Packet orchestration
rules/
  local.rules             Placeholder rule file for the next phase
tests/
  packet_parser_smoke.cpp Fast protocol parser smoke test
```

## Core Classes

- `nids::capture::ICaptureSource`
  Responsibility: abstract how packets enter the system.
  Reason: capture technology should be replaceable without touching detection or logging.

- `nids::pipeline::IPacketSink`
  Responsibility: stable handoff contract from capture to downstream processing.
  Reason: later we can insert queues, thread pools, or replay sources behind the same interface.

- `nids::parsing::IPacketParser` and `PacketParser`
  Responsibility: decode raw bytes into structured protocol models.
  Reason: parsing must stay pure so it is independently testable and safe under load.

- `nids::detection::IDetectionEngine`
  Responsibility: inspect parsed traffic and emit alerts.
  Reason: keeps signature and anomaly engines out of the pipeline orchestration code.

- `nids::decision::IDecisionEngine`
  Responsibility: map alerts to allowed actions while applying safety rules.
  Reason: prevention policy should remain explicit and auditable.

- `nids::prevention::IPreventionController`
  Responsibility: enforce blocks or no-op safely.
  Reason: operating-system side effects must stay isolated from analysis.

- `nids::logging::ILogger`
  Responsibility: record packets, alerts, and lifecycle events.
  Reason: logging must be replaceable later with async or remote sinks.

- `nids::pipeline::PacketPipeline`
  Responsibility: coordinate parser, detection, decision, prevention, and logging.
  Reason: orchestration belongs in one place; protocol logic and policies do not.

- `nids::app::Application`
  Responsibility: assemble modules and own lifecycle.
  Reason: keeps `main()` tiny and preserves a clean composition root.

## Phase 1 Decisions

- `libpcap` is used only in the adapter layer.
- Packet bytes are copied at capture time. This is the right tradeoff for correctness in the current single-threaded design because `libpcap` packet buffers are transient.
- Logging uses JSONL instead of ad hoc text so later dashboards, replay tools, and analytics can ingest the same output.
- Prevention is wired as an interface, but the default implementation is a no-op until we have whitelisting, stability checks, and rollback behavior.
- The parser handles Ethernet, single/stacked VLAN tags, IPv4, and TCP/UDP/ICMP. IPv6 and deeper reassembly are explicitly deferred.

## What I Would Build Next

1. Rule grammar and parser under `rules/` and `src/detection/`
2. Signature engine using parsed headers plus bounded payload inspection
3. Port-scan detector keyed by source IP and sliding time window
4. Stats subsystem: processed packets, malformed packets, drops, alert counts
5. Threaded pipeline with bounded queues and backpressure metrics

