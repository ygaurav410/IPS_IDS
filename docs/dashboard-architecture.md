# Dashboard Architecture

## Why the Dashboard Exists

Raw JSONL logs are fine for engineering validation, but they are not a humane operator surface. A usable IDS/IPS needs:

- a summary view for health and traffic posture
- an alert triage view
- a traffic context view
- a control surface for repeatable runs

## Current Frontend

The current dashboard is intentionally lightweight:

- static multi-page web UI
- no build step
- consumes the existing JSONL telemetry format directly
- works immediately by importing `logs/nids-events.jsonl`

Pages:

- `dashboard/index.html`: overview and operator summary
- `dashboard/alerts.html`: triage and filtering
- `dashboard/traffic.html`: packet and traffic context
- `dashboard/control.html`: command builder and future control bridge surface

This is the right first step because it gives you operator visibility without forcing a second backend stack prematurely.

## Data Model

The dashboard uses the telemetry already emitted by the sensor:

- `event_type=packet`
- `event_type=alert`
- `event_type=system`

That means the browser is reading the same truth your detection engine already produces.

## Next Backend Layer

To move from "import a log file" to "real live console", add a small telemetry/control service between the sensor and the browser.

Recommended responsibilities:

1. Tail or subscribe to sensor events in real time
2. Maintain rolling summaries and recent alerts
3. Expose REST endpoints for snapshots
4. Expose a WebSocket for live event streaming
5. Expose a tightly scoped command/control API

Recommended endpoints:

```text
GET  /api/events/recent
GET  /api/metrics/summary
GET  /api/alerts/recent
POST /api/control/capture/start
POST /api/control/capture/stop
POST /api/control/commands/run
WS   /ws/events
```

## Safety Notes For Command Execution

Do not let the browser execute arbitrary shell input directly.

Use an explicit backend allowlist:

- approved capture profiles
- approved diagnostic commands
- approved prevention toggles

Good examples:

- start capture with selected profile
- stop capture
- run anomaly validation preset
- run signature validation preset

Bad example:

- arbitrary shell command text from a browser form

## Recommended Implementation Path

1. Keep the current static dashboard as the operator UI
2. Add a small local service in a later phase
3. Feed live events to the frontend via WebSocket
4. Keep command execution behind a narrow allowlisted API
5. Add authentication before enabling prevention actions

## Why Not Jump Straight To React + Full Backend?

You could, but it would create extra moving parts before the IDS core is stable.

Right now the higher-value sequence is:

1. stabilize telemetry
2. stabilize detection
3. stabilize operator workflows
4. then add live control and richer frontend infrastructure

That keeps the architecture clean and the operational semantics understandable.
