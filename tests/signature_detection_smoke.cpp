#include <cassert>
#include <chrono>
#include <cstdint>
#include <string>
#include <vector>

#include "nids/detection/RuleParser.hpp"
#include "nids/detection/SignatureDetectionEngine.hpp"
#include "nids/models/Packet.hpp"

int main() {
    const std::string ruleText =
        R"RULE(alert tcp any any -> any 80 (msg:"Admin path request"; sid:2000001; rev:1; severity:high; content:"GET /admin";))RULE";

    nids::detection::RuleParser parser{};
    nids::detection::SignatureDetectionEngine engine(parser.parseText(ruleText));

    nids::models::RawPacket rawPacket{};
    rawPacket.metadata.timestamp = std::chrono::system_clock::now();
    rawPacket.bytes = {'G', 'E', 'T', ' ', '/', 'a', 'd', 'm', 'i', 'n', ' ', 'H', 'T', 'T', 'P'};

    nids::models::ParsedPacket parsedPacket{};
    parsedPacket.metadata = rawPacket.metadata;
    parsedPacket.networkProtocol = nids::models::NetworkProtocol::IPv4;
    parsedPacket.transportProtocol = nids::models::TransportProtocol::TCP;
    parsedPacket.payloadOffset = 0;
    parsedPacket.payloadLength = rawPacket.bytes.size();

    nids::models::IPv4Header ipv4{};
    ipv4.sourceAddress = "192.168.1.10";
    ipv4.destinationAddress = "192.168.1.20";
    parsedPacket.ipv4 = ipv4;

    nids::models::TcpHeader tcp{};
    tcp.sourcePort = 51515;
    tcp.destinationPort = 80;
    parsedPacket.tcp = tcp;

    const std::vector<nids::models::Alert> alerts = engine.inspect(rawPacket, parsedPacket);
    assert(alerts.size() == 1U);
    assert(alerts[0].signatureId == "2000001:1");
    assert(alerts[0].message == "Admin path request");
    assert(alerts[0].sourceAddress.has_value());
    assert(*alerts[0].sourceAddress == "192.168.1.10");

    tcp.destinationPort = 443;
    parsedPacket.tcp = tcp;
    const std::vector<nids::models::Alert> noAlerts = engine.inspect(rawPacket, parsedPacket);
    assert(noAlerts.empty());

    return 0;
}
