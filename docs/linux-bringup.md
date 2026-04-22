# Linux Bring-Up

This project is Linux-first. The goal of this guide is to get you from a fresh Linux VM to a real live-capture run with the smallest number of moving parts.

## 1. VirtualBox Network Setup

Use these settings before testing the sensor:

- Adapter mode: `Bridged Adapter`
- Promiscuous mode: `Allow All`
- Cable connected: enabled

Why this matters:

- `NAT` is fine for general internet access, but it hides a lot of network behavior from the VM.
- A NIDS needs visibility into actual packets, not just heavily translated guest traffic.
- Bridged mode is much closer to how you will test scans and suspicious flows realistically.

## 2. Install Build Dependencies

Ubuntu/Debian:

```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake libpcap-dev iproute2 tcpdump
```

Optional but useful for testing:

```bash
sudo apt-get install -y nmap netcat-openbsd
```

## 3. Confirm Your Interfaces

List interfaces:

```bash
ip -br addr
```

Check that the VM has a real interface such as `eth0` or `enp0s3`.

## 4. Build the Project

From the repo root:

```bash
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

Expected result:

- `packet_parser_smoke` should pass
- `nids_sensor` should build successfully

## 5. Run a Safe Capture Smoke Test

Run a short capture first:

```bash
sudo ./build/nids_sensor --interface eth0 --filter "tcp or udp or icmp" --count 25
```

Replace `eth0` with your actual interface name.

Expected result:

- The process starts cleanly
- JSON events are printed to stdout unless `--quiet` is used
- Events are written to `logs/nids-events.jsonl`

## 6. Generate Traffic for Validation

In a second terminal inside the VM:

```bash
ping -c 4 8.8.8.8
```

Or:

```bash
nc -vz scanme.nmap.org 80
```

Then inspect the log:

```bash
tail -n 20 logs/nids-events.jsonl
```

You should see packet records with fields like:

- `src_ip`
- `dst_ip`
- `transport_protocol`
- `src_port`
- `dst_port`
- `payload_preview_hex`

## 7. Common Failure Modes

If the build fails with missing `pcap.h`:

- `libpcap-dev` is not installed correctly

If capture fails with permission errors:

- run with `sudo`, or
- later we can set Linux capabilities on the binary

If the sensor runs but sees almost no traffic:

- check VirtualBox adapter mode
- check promiscuous mode
- confirm you are capturing from the correct interface

If you only see loopback traffic:

- you are probably testing the wrong interface
- verify with `tcpdump -i <iface>`

## 8. Minimal Validation Target

Before we move to Phase 2, I want you to confirm these four things:

1. `cmake` build succeeds in Linux
2. `ctest` passes
3. `nids_sensor` captures at least 20 packets
4. `logs/nids-events.jsonl` contains parsed TCP, UDP, or ICMP fields

Once that is true, we move into the rule parser and signature engine.

## 9. Signature Detection Validation

After rebuilding with the Phase 2 changes:

```bash
cmake --build build
ctest --test-dir build --output-on-failure
```

Start the sensor with the bundled rules:

```bash
sudo ./build/nids_sensor --interface eth0 --rules rules/local.rules --count 100
```

In another terminal, generate matching traffic:

```bash
ping -c 2 8.8.8.8
```

```bash
curl -v http://example.com/admin
```

Then inspect the log:

```bash
grep '"event_type":"alert"' logs/nids-events.jsonl | tail -n 10
```

Expected alerts from the sample rules:

- `ICMP echo observed`
- `HTTP admin path request`

## 10. Anomaly Detection Validation

Rebuild first:

```bash
cmake --build build
ctest --test-dir build --output-on-failure
```

Start the sensor with lower thresholds that are easier to validate in a lab VM:

```bash
sudo ./build/nids_sensor \
  --interface eth0 \
  --rules rules/local.rules \
  --filter "tcp or udp or icmp" \
  --port-scan-threshold 6 \
  --traffic-spike-threshold 12 \
  --count 400
```

In another terminal, trigger a TCP SYN scan:

```bash
nmap -sS -Pn -p 20-40 scanme.nmap.org
```

Then trigger a short traffic spike:

```bash
sudo ping -i 0.05 -c 20 8.8.8.8
```

Inspect anomaly alerts:

```bash
grep '"engine":"anomaly"' logs/nids-events.jsonl | tail -n 20
```

Expected anomaly signatures:

- `anomaly.port_scan`
- `anomaly.traffic_spike`

## 11. Dashboard Review

Once you have a real `logs/nids-events.jsonl`, open the dashboard:

```bash
chmod +x scripts/serve_dashboard.sh
./scripts/serve_dashboard.sh 8080
```

Then open:

```text
http://127.0.0.1:8080
```

Use `Load JSONL Log` and select `logs/nids-events.jsonl`.

Recommended operator flow:

1. `Overview` for posture and recent alerts
2. `Alerts` for triage and filtering
3. `Traffic` for packet context and top talkers
4. `Control` for repeatable run profiles and command generation
