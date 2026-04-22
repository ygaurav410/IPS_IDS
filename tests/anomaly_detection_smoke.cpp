#include <cassert>
#include <chrono>
#include <cstdint>
#include <string>
#include <vector>

#include "nids/config/RuntimeConfig.hpp"
#include "nids/detection/AnomalyDetectionEngine.hpp"
#include "nids/models/Packet.hpp"

namespace {

nids::models::ParsedPacket makeTcpSynPacket(const std::chrono::system_clock::time_point timestamp,
                                            const std::string& sourceAddress,
                                            const std::uint16_t destinationPort) {
    nids::models::ParsedPacket packet{};
    packet.metadata.timestamp = timestamp;
    packet.networkProtocol = nids::models::NetworkProtocol::IPv4;
    packet.transportProtocol = nids::models::TransportProtocol::TCP;

    nids::models::IPv4Header ipv4{};
    ipv4.sourceAddress = sourceAddress;
    ipv4.destinationAddress = "192.168.1.1";
    packet.ipv4 = ipv4;

    nids::models::TcpHeader tcp{};
    tcp.sourcePort = 50000;
    tcp.destinationPort = destinationPort;
    tcp.flags = 0x02U;
    packet.tcp = tcp;
    return packet;
}

nids::models::ParsedPacket makeIcmpPacket(const std::chrono::system_clock::time_point timestamp,
                                          const std::string& sourceAddress) {
    nids::models::ParsedPacket packet{};
    packet.metadata.timestamp = timestamp;
    packet.networkProtocol = nids::models::NetworkProtocol::IPv4;
    packet.transportProtocol = nids::models::TransportProtocol::ICMP;

    nids::models::IPv4Header ipv4{};
    ipv4.sourceAddress = sourceAddress;
    ipv4.destinationAddress = "8.8.8.8";
    packet.ipv4 = ipv4;

    nids::models::IcmpHeader icmp{};
    icmp.type = 8;
    icmp.code = 0;
    packet.icmp = icmp;
    return packet;
}

}  // namespace

int main() {
    nids::config::DetectionConfig config{};
    config.signatureEngineEnabled = false;
    config.anomalyEngineEnabled = true;
    config.portScanUniquePortThreshold = 3;
    config.portScanWindowMs = 1000;
    config.trafficSpikePacketThreshold = 4;
    config.trafficSpikeWindowMs = 500;
    config.anomalyAlertCooldownMs = 5000;

    nids::detection::AnomalyDetectionEngine engine(config);
    nids::models::RawPacket rawPacket{};

    const auto base = std::chrono::system_clock::now();

    assert(engine.inspect(rawPacket, makeTcpSynPacket(base, "10.0.0.10", 22)).empty());
    assert(engine.inspect(rawPacket, makeTcpSynPacket(base + std::chrono::milliseconds(100), "10.0.0.10", 23)).empty());
    const auto portScanAlerts =
        engine.inspect(rawPacket, makeTcpSynPacket(base + std::chrono::milliseconds(200), "10.0.0.10", 80));
    assert(portScanAlerts.size() == 1U);
    assert(portScanAlerts[0].signatureId == "anomaly.port_scan");

    assert(engine.inspect(rawPacket, makeIcmpPacket(base + std::chrono::milliseconds(2000), "10.0.0.20")).empty());
    assert(engine.inspect(rawPacket, makeIcmpPacket(base + std::chrono::milliseconds(2100), "10.0.0.20")).empty());
    assert(engine.inspect(rawPacket, makeIcmpPacket(base + std::chrono::milliseconds(2200), "10.0.0.20")).empty());
    const auto trafficSpikeAlerts =
        engine.inspect(rawPacket, makeIcmpPacket(base + std::chrono::milliseconds(2300), "10.0.0.20"));
    assert(trafficSpikeAlerts.size() == 1U);
    assert(trafficSpikeAlerts[0].signatureId == "anomaly.traffic_spike");

    return 0;
}
