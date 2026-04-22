const STORAGE_KEY = "ips_ids_dashboard_events_v1";
const SOURCE_KEY = "ips_ids_dashboard_source_v1";
const SAMPLE_PATH = "data/sample-events.jsonl";

document.addEventListener("DOMContentLoaded", async () => {
    bindGlobalControls();
    await ensureDatasetLoaded();
    renderPage();
});

function bindGlobalControls() {
    const fileInputs = document.querySelectorAll("[data-action='load-file']");
    fileInputs.forEach((input) => {
        input.addEventListener("change", async (event) => {
            const [file] = event.target.files || [];
            if (!file) {
                return;
            }

            const text = await file.text();
            const events = parseJsonLines(text);
            persistEvents(events, `Imported ${file.name}`);
            renderPage();
            input.value = "";
        });
    });

    const sampleButtons = document.querySelectorAll("[data-action='load-sample']");
    sampleButtons.forEach((button) => {
        button.addEventListener("click", async () => {
            const response = await fetch(SAMPLE_PATH);
            const text = await response.text();
            const events = parseJsonLines(text);
            persistEvents(events, "Bundled sample telemetry");
            renderPage();
        });
    });

    const clearButtons = document.querySelectorAll("[data-action='clear-data']");
    clearButtons.forEach((button) => {
        button.addEventListener("click", () => {
            localStorage.removeItem(STORAGE_KEY);
            localStorage.removeItem(SOURCE_KEY);
            void ensureDatasetLoaded().then(() => renderPage());
        });
    });
}

async function ensureDatasetLoaded() {
    if (loadEvents().length > 0) {
        return;
    }

    const response = await fetch(SAMPLE_PATH);
    const text = await response.text();
    const events = parseJsonLines(text);
    persistEvents(events, "Bundled sample telemetry");
}

function persistEvents(events, sourceLabel) {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(events));
    localStorage.setItem(SOURCE_KEY, sourceLabel);
}

function loadEvents() {
    try {
        const raw = localStorage.getItem(STORAGE_KEY);
        if (!raw) {
            return [];
        }

        const parsed = JSON.parse(raw);
        return Array.isArray(parsed) ? parsed.map(normalizeEvent).filter(Boolean) : [];
    } catch (error) {
        console.error("Failed to load stored events", error);
        return [];
    }
}

function currentSourceLabel() {
    return localStorage.getItem(SOURCE_KEY) || "No telemetry loaded";
}

function parseJsonLines(text) {
    return text
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter(Boolean)
        .map((line) => normalizeEvent(JSON.parse(line)));
}

function normalizeEvent(event) {
    if (!event || typeof event !== "object") {
        return null;
    }

    const timestamp = event.timestamp ? new Date(event.timestamp) : null;
    return {
        ...event,
        _timestamp: timestamp && !Number.isNaN(timestamp.getTime()) ? timestamp : null,
    };
}

function renderPage() {
    const events = sortByTime(loadEvents());
    const stats = deriveStats(events);
    renderChrome(stats);

    const page = document.body.dataset.page;
    if (page === "overview") {
        renderOverview(stats);
    } else if (page === "alerts") {
        renderAlerts(stats);
    } else if (page === "traffic") {
        renderTraffic(stats);
    } else if (page === "control") {
        renderControl(stats);
    }
}

function renderChrome(stats) {
    setText("[data-bind='source-label']", currentSourceLabel());
    setText("[data-bind='event-count']", `${stats.events.length} telemetry events`);
    setText("[data-bind='alert-count']", `${stats.alerts.length} alerts`);
    setText("[data-bind='packet-count']", `${stats.packets.length} packets`);
}

function deriveStats(events) {
    const packets = events.filter((event) => event.event_type === "packet");
    const alerts = events.filter((event) => event.event_type === "alert");
    const systems = events.filter((event) => event.event_type === "system");

    const uniqueSources = new Set(
        packets.map((event) => event.src_ip).filter(Boolean)
            .concat(alerts.map((event) => event.src_ip).filter(Boolean))
    );

    const protocolCounts = countBy(packets, (event) => event.transport_protocol || "unknown");
    const severityCounts = countBy(alerts, (event) => event.severity || "info");
    const alertEngineCounts = countBy(alerts, (event) => event.engine || "unknown");
    const topTalkers = countBy(packets, (event) => event.src_ip || "unknown");
    const destinationPorts = countBy(
        packets.filter((event) => typeof event.dst_port === "number"),
        (event) => String(event.dst_port)
    );
    const alertSignatures = countBy(alerts, (event) => event.signature_id || "unknown");
    const interfaces = Array.from(new Set(packets.map((event) => event.interface).filter(Boolean)));

    return {
        events,
        packets,
        alerts,
        systems,
        uniqueSources,
        protocolCounts,
        severityCounts,
        alertEngineCounts,
        topTalkers,
        destinationPorts,
        alertSignatures,
        interfaces,
        latestAlert: alerts.at(-1) || null,
        activity: buildActivityBuckets(events, 14),
    };
}

function renderOverview(stats) {
    setText("[data-bind='overview-total-events']", String(stats.events.length));
    setText("[data-bind='overview-total-alerts']", String(stats.alerts.length));
    setText("[data-bind='overview-total-packets']", String(stats.packets.length));
    setText("[data-bind='overview-unique-sources']", String(stats.uniqueSources.size));

    setHTML(
        "[data-bind='overview-protocol-chart']",
        renderBarRows(toSortedEntries(stats.protocolCounts), "No packet protocols yet.")
    );
    setHTML(
        "[data-bind='overview-severity-chart']",
        renderBarRows(toSortedEntries(stats.severityCounts, severityRank), "No alerts yet.")
    );
    setHTML(
        "[data-bind='overview-activity']",
        renderTimeline(stats.activity)
    );
    setHTML(
        "[data-bind='overview-top-talkers']",
        renderTopList(toSortedEntries(stats.topTalkers), "No traffic sources observed.")
    );
    setHTML(
        "[data-bind='overview-alert-feed']",
        renderAlertCards(stats.alerts.slice(-5).reverse())
    );
    setHTML(
        "[data-bind='overview-system-feed']",
        renderSystemCards(stats.systems.slice(-6).reverse())
    );
}

function renderAlerts(stats) {
    const severityFilter = document.querySelector("[data-filter='severity']");
    const engineFilter = document.querySelector("[data-filter='engine']");
    const searchFilter = document.querySelector("[data-filter='search']");

    populateSelect(severityFilter, ["all"].concat(Object.keys(stats.severityCounts)));
    populateSelect(engineFilter, ["all"].concat(Object.keys(stats.alertEngineCounts)));

    const rerender = () => {
        const severity = severityFilter.value;
        const engine = engineFilter.value;
        const query = searchFilter.value.trim().toLowerCase();

        const filtered = stats.alerts.filter((alert) => {
            const matchesSeverity = severity === "all" || (alert.severity || "info") === severity;
            const matchesEngine = engine === "all" || (alert.engine || "unknown") === engine;
            const haystack = [
                alert.message,
                alert.signature_id,
                alert.src_ip,
                alert.dst_ip,
            ].join(" ").toLowerCase();
            const matchesQuery = !query || haystack.includes(query);
            return matchesSeverity && matchesEngine && matchesQuery;
        });

        setText("[data-bind='alerts-visible-count']", `${filtered.length} visible`);
        setHTML("[data-bind='alerts-table']", renderAlertsTable(filtered));
        setHTML(
            "[data-bind='alerts-signature-breakdown']",
            renderBarRows(toSortedEntries(stats.alertSignatures), "No alert signatures observed.")
        );
        setHTML(
            "[data-bind='alerts-featured']",
            renderAlertCards(filtered.slice(-4).reverse())
        );
    };

    severityFilter.onchange = rerender;
    engineFilter.onchange = rerender;
    searchFilter.oninput = rerender;
    rerender();
}

function renderTraffic(stats) {
    setText("[data-bind='traffic-total-packets']", String(stats.packets.length));
    setText("[data-bind='traffic-total-protocols']", String(Object.keys(stats.protocolCounts).length));
    setText("[data-bind='traffic-total-ports']", String(Object.keys(stats.destinationPorts).length));
    setText("[data-bind='traffic-interfaces']", stats.interfaces.join(", ") || "n/a");

    setHTML(
        "[data-bind='traffic-activity']",
        renderTimeline(stats.activity)
    );
    setHTML(
        "[data-bind='traffic-protocol-breakdown']",
        renderBarRows(toSortedEntries(stats.protocolCounts), "No protocol distribution available.")
    );
    setHTML(
        "[data-bind='traffic-port-breakdown']",
        renderBarRows(toSortedEntries(stats.destinationPorts), "No destination ports seen yet.")
    );
    setHTML(
        "[data-bind='traffic-talkers']",
        renderTopList(toSortedEntries(stats.topTalkers), "No traffic sources observed.")
    );
    setHTML(
        "[data-bind='traffic-packet-stream']",
        renderPacketCards(stats.packets.slice(-10).reverse())
    );
}

function renderControl(stats) {
    const interfaceField = document.querySelector("[data-control='interface']");
    const rulesField = document.querySelector("[data-control='rules']");
    const filterField = document.querySelector("[data-control='filter']");
    const countField = document.querySelector("[data-control='count']");
    const portScanField = document.querySelector("[data-control='port-scan-threshold']");
    const trafficSpikeField = document.querySelector("[data-control='traffic-spike-threshold']");
    const quietField = document.querySelector("[data-control='quiet']");

    if (stats.interfaces.length > 0 && !interfaceField.value) {
        interfaceField.value = stats.interfaces[0];
    }

    const profileButtons = document.querySelectorAll("[data-profile]");
    profileButtons.forEach((button) => {
        button.onclick = () => {
            const profile = button.dataset.profile;
            if (profile === "baseline") {
                filterField.value = "tcp or udp or icmp";
                countField.value = "200";
                portScanField.value = "10";
                trafficSpikeField.value = "50";
                quietField.checked = false;
            } else if (profile === "signatures") {
                filterField.value = "tcp or udp or icmp";
                countField.value = "150";
                portScanField.value = "10";
                trafficSpikeField.value = "50";
                quietField.checked = true;
            } else if (profile === "anomaly-lab") {
                filterField.value = "tcp or udp or icmp";
                countField.value = "500";
                portScanField.value = "6";
                trafficSpikeField.value = "12";
                quietField.checked = true;
            }
            updateCommandPreview();
        };
    });

    const updateCommandPreview = () => {
        const parts = [
            "sudo ./build/nids_sensor",
            `--interface ${shellEscape(interfaceField.value || "eth0")}`,
            `--rules ${shellEscape(rulesField.value || "rules/local.rules")}`,
            `--filter ${shellEscape(filterField.value || "tcp or udp or icmp")}`,
            `--count ${shellEscape(countField.value || "200")}`,
            `--port-scan-threshold ${shellEscape(portScanField.value || "10")}`,
            `--traffic-spike-threshold ${shellEscape(trafficSpikeField.value || "50")}`,
        ];

        if (quietField.checked) {
            parts.push("--quiet");
        }

        const command = parts.join(" ");
        setText("[data-bind='control-command']", command);
    };

    [interfaceField, rulesField, filterField, countField, portScanField, trafficSpikeField, quietField]
        .forEach((field) => {
            field.oninput = updateCommandPreview;
            field.onchange = updateCommandPreview;
        });

    const copyButton = document.querySelector("[data-action='copy-command']");
    copyButton.onclick = async () => {
        const command = document.querySelector("[data-bind='control-command']").textContent;
        try {
            await navigator.clipboard.writeText(command);
            copyButton.textContent = "Copied";
            window.setTimeout(() => {
                copyButton.textContent = "Copy Command";
            }, 1400);
        } catch (error) {
            console.error("Copy failed", error);
        }
    };

    setHTML(
        "[data-bind='control-recent-alerts']",
        renderAlertCards(stats.alerts.slice(-4).reverse())
    );
    setHTML(
        "[data-bind='control-bridge-status']",
        `
            <div class="status-card">
                <span class="badge offline">Bridge Offline</span>
                <div class="event-meta">
                    <span>Current UI mode: log import + command generation</span>
                    <span>Next step: backend API + WebSocket relay</span>
                </div>
                <p class="panel-copy">This dashboard is already useful for review, triage, and operator training. For one-click execution, we need a control bridge that can expose the sensor, capture profiles, and safe command runners behind authenticated endpoints.</p>
            </div>
            <div class="code-block">POST /api/control/capture/start
POST /api/control/capture/stop
POST /api/control/commands/run
GET  /api/events/recent
GET  /api/metrics/summary
WS   /ws/events</div>
        `
    );

    updateCommandPreview();
}

function renderBarRows(entries, emptyMessage) {
    if (entries.length === 0) {
        return renderEmptyState(emptyMessage);
    }

    const maxValue = Math.max(...entries.map((entry) => entry.value), 1);
    return `<div class="chart-list">${entries.map((entry) => `
        <div class="bar-row">
            <div class="bar-label">${escapeHtml(entry.label)}</div>
            <div class="bar-track"><div class="bar-fill" style="width:${(entry.value / maxValue) * 100}%"></div></div>
            <div class="bar-value">${entry.value}</div>
        </div>
    `).join("")}</div>`;
}

function renderTimeline(buckets) {
    if (buckets.length === 0) {
        return renderEmptyState("No activity buckets available.");
    }

    const maxCount = Math.max(...buckets.map((bucket) => bucket.count), 1);
    return `
        <div class="timeline">
            ${buckets.map((bucket) => `
                <div class="timeline-bar"
                     data-count="${bucket.count} events"
                     title="${escapeHtml(bucket.label)}"
                     style="height:${Math.max(14, (bucket.count / maxCount) * 210)}px"></div>
            `).join("")}
        </div>
        <div class="timeline-legend">
            <span>${escapeHtml(buckets[0]?.label || "")}</span>
            <span>${escapeHtml(buckets[buckets.length - 1]?.label || "")}</span>
        </div>
    `;
}

function renderTopList(entries, emptyMessage) {
    if (entries.length === 0) {
        return renderEmptyState(emptyMessage);
    }

    return `<div class="stack">${entries.slice(0, 8).map((entry) => `
        <div class="event-card">
            <strong>${escapeHtml(entry.label)}</strong>
            <div class="event-meta">
                <span>${entry.value} events</span>
            </div>
        </div>
    `).join("")}</div>`;
}

function renderAlertCards(alerts) {
    if (alerts.length === 0) {
        return renderEmptyState("No alerts loaded.");
    }

    return `<div class="stack" data-stagger>${alerts.map((alert) => `
        <article class="event-card">
            <span class="badge ${escapeHtml(alert.severity || "info")}">${escapeHtml(alert.severity || "info")}</span>
            <div class="event-meta">
                <span>${escapeHtml(formatTime(alert._timestamp))}</span>
                <span>${escapeHtml(alert.engine || "unknown")}</span>
                <span>${escapeHtml(alert.signature_id || "n/a")}</span>
            </div>
            <strong>${escapeHtml(alert.message || "Untitled alert")}</strong>
            <div class="event-meta">
                <span>${escapeHtml(alert.src_ip || "n/a")} -> ${escapeHtml(alert.dst_ip || "n/a")}</span>
            </div>
        </article>
    `).join("")}</div>`;
}

function renderSystemCards(events) {
    if (events.length === 0) {
        return renderEmptyState("No system events loaded.");
    }

    return `<div class="stack" data-stagger>${events.map((event) => `
        <article class="event-card">
            <span class="badge ${escapeHtml(event.severity || "info")}">${escapeHtml(event.severity || "info")}</span>
            <div class="event-meta">
                <span>${escapeHtml(formatTime(event._timestamp))}</span>
                <span>${escapeHtml(event.component || "system")}</span>
            </div>
            <strong>${escapeHtml(event.message || "System event")}</strong>
        </article>
    `).join("")}</div>`;
}

function renderAlertsTable(alerts) {
    if (alerts.length === 0) {
        return renderEmptyState("No alerts match the current filter.");
    }

    return `
        <div class="table-wrap">
            <table>
                <thead>
                    <tr>
                        <th>Time</th>
                        <th>Severity</th>
                        <th>Engine</th>
                        <th>Signature</th>
                        <th>Source</th>
                        <th>Destination</th>
                        <th>Message</th>
                    </tr>
                </thead>
                <tbody>
                    ${alerts.slice().reverse().map((alert) => `
                        <tr>
                            <td>${escapeHtml(formatTime(alert._timestamp))}</td>
                            <td><span class="badge ${escapeHtml(alert.severity || "info")}">${escapeHtml(alert.severity || "info")}</span></td>
                            <td>${escapeHtml(alert.engine || "unknown")}</td>
                            <td>${escapeHtml(alert.signature_id || "n/a")}</td>
                            <td>${escapeHtml(alert.src_ip || "n/a")}</td>
                            <td>${escapeHtml(alert.dst_ip || "n/a")}</td>
                            <td>${escapeHtml(alert.message || "")}</td>
                        </tr>
                    `).join("")}
                </tbody>
            </table>
        </div>
    `;
}

function renderPacketCards(packets) {
    if (packets.length === 0) {
        return renderEmptyState("No packet telemetry loaded.");
    }

    return `<div class="stack" data-stagger>${packets.map((packet) => `
        <article class="packet-card">
            <div class="event-meta">
                <span>${escapeHtml(formatTime(packet._timestamp))}</span>
                <span>${escapeHtml(packet.interface || "n/a")}</span>
                <span>${escapeHtml(packet.transport_protocol || "unknown")}</span>
            </div>
            <strong>${escapeHtml(packet.src_ip || packet.src_mac || "n/a")} -> ${escapeHtml(packet.dst_ip || packet.dst_mac || "n/a")}</strong>
            <div class="packet-meta">
                <span>dst port ${packet.dst_port ?? "n/a"}</span>
                <span>payload ${packet.payload_length ?? 0} bytes</span>
                <span>captured ${packet.captured_length ?? 0}</span>
            </div>
            <div class="subtle">${escapeHtml(packet.payload_preview_hex || "No payload preview")}</div>
        </article>
    `).join("")}</div>`;
}

function renderEmptyState(message) {
    return `<div class="empty-state">${escapeHtml(message)}</div>`;
}

function buildActivityBuckets(events, bucketCount) {
    if (events.length === 0) {
        return [];
    }

    const timestamps = events.map((event) => event._timestamp?.getTime()).filter((value) => Number.isFinite(value));
    if (timestamps.length === 0) {
        return [];
    }

    const min = Math.min(...timestamps);
    const max = Math.max(...timestamps);
    const span = Math.max(max - min, 1);
    const width = Math.ceil(span / bucketCount);
    const buckets = Array.from({ length: bucketCount }, (_, index) => {
        const start = min + index * width;
        return {
            start,
            end: start + width,
            count: 0,
            label: formatTime(new Date(start)),
        };
    });

    events.forEach((event) => {
        if (!event._timestamp) {
            return;
        }
        const position = Math.min(
            bucketCount - 1,
            Math.floor((event._timestamp.getTime() - min) / width)
        );
        buckets[position].count += 1;
    });

    return buckets;
}

function countBy(items, keyFn) {
    return items.reduce((accumulator, item) => {
        const key = keyFn(item);
        accumulator[key] = (accumulator[key] || 0) + 1;
        return accumulator;
    }, {});
}

function toSortedEntries(counts, customRank) {
    return Object.entries(counts)
        .map(([label, value]) => ({ label, value }))
        .sort((left, right) => {
            if (customRank) {
                return customRank(left.label) - customRank(right.label);
            }
            return right.value - left.value || left.label.localeCompare(right.label);
        });
}

function severityRank(label) {
    const order = {
        critical: 0,
        high: 1,
        medium: 2,
        low: 3,
        info: 4,
    };
    return order[label] ?? 99;
}

function populateSelect(select, options) {
    if (!select) {
        return;
    }

    const currentValue = select.value;
    select.innerHTML = options.map((option) => `
        <option value="${escapeHtml(option)}">${escapeHtml(option)}</option>
    `).join("");

    if (options.includes(currentValue)) {
        select.value = currentValue;
    }
}

function sortByTime(events) {
    return events.slice().sort((left, right) => {
        const leftTime = left._timestamp ? left._timestamp.getTime() : 0;
        const rightTime = right._timestamp ? right._timestamp.getTime() : 0;
        return leftTime - rightTime;
    });
}

function setText(selector, value) {
    document.querySelectorAll(selector).forEach((node) => {
        node.textContent = value;
    });
}

function setHTML(selector, value) {
    document.querySelectorAll(selector).forEach((node) => {
        node.innerHTML = value;
    });
}

function formatTime(timestamp) {
    if (!timestamp) {
        return "n/a";
    }

    return new Intl.DateTimeFormat(undefined, {
        month: "short",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
    }).format(timestamp);
}

function shellEscape(value) {
    return `'${String(value).replace(/'/g, `'\\''`)}'`;
}

function escapeHtml(value) {
    return String(value)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
}
