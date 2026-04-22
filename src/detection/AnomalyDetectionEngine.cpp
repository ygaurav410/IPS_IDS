#include "nids/detection/AnomalyDetectionEngine.hpp"

#include <algorithm>
#include <optional>
#include <string>
#include <unordered_set>
#include <vector>

namespace nids::detection {
namespace {

std::optional<std::string> sourceAddressOf(const models::ParsedPacket& parsedPacket) {
    if (parsedPacket.ipv4.has_value()) {
        return parsedPacket.ipv4->sourceAddress;
    }
    return std::nullopt;
}

std::optional<std::uint16_t> destinationPortOf(const models::ParsedPacket& parsedPacket) {
    if (parsedPacket.tcp.has_value()) {
        return parsedPacket.tcp->destinationPort;
    }
    if (parsedPacket.udp.has_value()) {
        return parsedPacket.udp->destinationPort;
    }
    return std::nullopt;
}

bool isSynOnlyTcpPacket(const models::ParsedPacket& parsedPacket) {
    if (!parsedPacket.tcp.has_value()) {
        return false;
    }

    const bool synSet = (parsedPacket.tcp->flags & 0x02U) != 0U;
    const bool ackSet = (parsedPacket.tcp->flags & 0x10U) != 0U;
    return synSet && !ackSet;
}

template <typename TValue>
void evictOlderThan(std::deque<TValue>& values,
                    const std::chrono::system_clock::time_point cutoff,
                    const auto& timestampOf) {
    while (!values.empty() && timestampOf(values.front()) < cutoff) {
        values.pop_front();
    }
}

models::Alert buildPortScanAlert(const std::chrono::system_clock::time_point timestamp,
                                 const std::string& sourceAddress,
                                 const std::size_t uniquePorts,
                                 const config::DetectionConfig& config) {
    models::Alert alert{};
    alert.timestamp = timestamp;
    alert.engine = "anomaly";
    alert.signatureId = "anomaly.port_scan";
    alert.severity = models::AlertSeverity::High;
    alert.message = "Possible TCP SYN port scan detected: " + std::to_string(uniquePorts) +
                    " unique destination ports in " + std::to_string(config.portScanWindowMs) + " ms";
    alert.sourceAddress = sourceAddress;
    return alert;
}

models::Alert buildTrafficSpikeAlert(const std::chrono::system_clock::time_point timestamp,
                                     const std::string& sourceAddress,
                                     const std::size_t packetCount,
                                     const config::DetectionConfig& config) {
    models::Alert alert{};
    alert.timestamp = timestamp;
    alert.engine = "anomaly";
    alert.signatureId = "anomaly.traffic_spike";
    alert.severity = models::AlertSeverity::Medium;
    alert.message = "Traffic spike detected: " + std::to_string(packetCount) +
                    " packets in " + std::to_string(config.trafficSpikeWindowMs) + " ms";
    alert.sourceAddress = sourceAddress;
    return alert;
}

bool cooldownExpired(const std::chrono::system_clock::time_point lastAlert,
                     const std::chrono::system_clock::time_point now,
                     const int cooldownMs) {
    if (lastAlert.time_since_epoch().count() == 0) {
        return true;
    }

    return now - lastAlert >= std::chrono::milliseconds(cooldownMs);
}

}  // namespace

AnomalyDetectionEngine::AnomalyDetectionEngine(config::DetectionConfig config)
    : config_(std::move(config)) {}

std::vector<models::Alert> AnomalyDetectionEngine::inspect(const models::RawPacket&,
                                                           const models::ParsedPacket& parsedPacket) {
    std::vector<models::Alert> alerts{};

    const std::optional<std::string> sourceAddress = sourceAddressOf(parsedPacket);
    if (!sourceAddress.has_value()) {
        return alerts;
    }

    SourceState& state = sourceStates_[*sourceAddress];
    const auto now = parsedPacket.metadata.timestamp;

    state.packetTimes.push_back(now);
    evictOlderThan(state.packetTimes,
                   now - std::chrono::milliseconds(config_.trafficSpikeWindowMs),
                   [](const auto& value) { return value; });

    if (config_.trafficSpikePacketThreshold > 0U &&
        state.packetTimes.size() >= config_.trafficSpikePacketThreshold &&
        cooldownExpired(state.lastTrafficSpikeAlert, now, config_.anomalyAlertCooldownMs)) {
        alerts.push_back(buildTrafficSpikeAlert(now, *sourceAddress, state.packetTimes.size(), config_));
        state.lastTrafficSpikeAlert = now;
    }

    if (isSynOnlyTcpPacket(parsedPacket)) {
        const std::optional<std::uint16_t> destinationPort = destinationPortOf(parsedPacket);
        if (destinationPort.has_value()) {
            state.synPortAttempts.emplace_back(now, *destinationPort);
            evictOlderThan(state.synPortAttempts,
                           now - std::chrono::milliseconds(config_.portScanWindowMs),
                           [](const auto& value) { return value.first; });

            std::unordered_set<std::uint16_t> uniquePorts{};
            uniquePorts.reserve(state.synPortAttempts.size());
            for (const auto& attempt : state.synPortAttempts) {
                uniquePorts.insert(attempt.second);
            }

            if (config_.portScanUniquePortThreshold > 0U &&
                uniquePorts.size() >= config_.portScanUniquePortThreshold &&
                cooldownExpired(state.lastPortScanAlert, now, config_.anomalyAlertCooldownMs)) {
                alerts.push_back(buildPortScanAlert(now, *sourceAddress, uniquePorts.size(), config_));
                state.lastPortScanAlert = now;
            }
        }
    }

    return alerts;
}

}  // namespace nids::detection
