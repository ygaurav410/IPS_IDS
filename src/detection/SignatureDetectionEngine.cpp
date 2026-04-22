#include "nids/detection/SignatureDetectionEngine.hpp"

#include <algorithm>
#include <cstddef>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "nids/detection/RuleParser.hpp"

namespace nids::detection {
namespace {

bool protocolMatches(const RuleProtocol protocol, const models::ParsedPacket& parsedPacket) {
    switch (protocol) {
    case RuleProtocol::Any:
        return true;
    case RuleProtocol::IP:
        return parsedPacket.networkProtocol == models::NetworkProtocol::IPv4 ||
               parsedPacket.networkProtocol == models::NetworkProtocol::IPv6;
    case RuleProtocol::TCP:
        return parsedPacket.transportProtocol == models::TransportProtocol::TCP;
    case RuleProtocol::UDP:
        return parsedPacket.transportProtocol == models::TransportProtocol::UDP;
    case RuleProtocol::ICMP:
        return parsedPacket.transportProtocol == models::TransportProtocol::ICMP;
    default:
        return false;
    }
}

std::optional<std::string> sourceAddressOf(const models::ParsedPacket& parsedPacket) {
    if (parsedPacket.ipv4.has_value()) {
        return parsedPacket.ipv4->sourceAddress;
    }
    return std::nullopt;
}

std::optional<std::string> destinationAddressOf(const models::ParsedPacket& parsedPacket) {
    if (parsedPacket.ipv4.has_value()) {
        return parsedPacket.ipv4->destinationAddress;
    }
    return std::nullopt;
}

std::optional<std::uint16_t> sourcePortOf(const models::ParsedPacket& parsedPacket) {
    if (parsedPacket.tcp.has_value()) {
        return parsedPacket.tcp->sourcePort;
    }
    if (parsedPacket.udp.has_value()) {
        return parsedPacket.udp->sourcePort;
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

bool addressMatches(const AddressPattern& pattern, const std::optional<std::string>& actualAddress) {
    return pattern.any || (actualAddress.has_value() && *actualAddress == pattern.ipv4Address);
}

bool portMatches(const PortPattern& pattern, const std::optional<std::uint16_t>& actualPort) {
    return pattern.any || (actualPort.has_value() && *actualPort == pattern.port);
}

bool endpointMatches(const AddressPattern& addressPattern,
                     const PortPattern& portPattern,
                     const std::optional<std::string>& actualAddress,
                     const std::optional<std::uint16_t>& actualPort) {
    return addressMatches(addressPattern, actualAddress) && portMatches(portPattern, actualPort);
}

bool headerMatchesForward(const SignatureRule& rule, const models::ParsedPacket& parsedPacket) {
    return endpointMatches(rule.sourceAddress,
                           rule.sourcePort,
                           sourceAddressOf(parsedPacket),
                           sourcePortOf(parsedPacket)) &&
           endpointMatches(rule.destinationAddress,
                           rule.destinationPort,
                           destinationAddressOf(parsedPacket),
                           destinationPortOf(parsedPacket));
}

bool headerMatchesReverse(const SignatureRule& rule, const models::ParsedPacket& parsedPacket) {
    return endpointMatches(rule.sourceAddress,
                           rule.sourcePort,
                           destinationAddressOf(parsedPacket),
                           destinationPortOf(parsedPacket)) &&
           endpointMatches(rule.destinationAddress,
                           rule.destinationPort,
                           sourceAddressOf(parsedPacket),
                           sourcePortOf(parsedPacket));
}

bool payloadMatches(const ContentPattern& content,
                    const models::RawPacket& rawPacket,
                    const models::ParsedPacket& parsedPacket) {
    if (content.bytes.empty()) {
        return true;
    }

    if (parsedPacket.payloadLength < content.bytes.size() || parsedPacket.payloadOffset >= rawPacket.bytes.size()) {
        return false;
    }

    const std::size_t availablePayload =
        std::min<std::size_t>(parsedPacket.payloadLength, rawPacket.bytes.size() - parsedPacket.payloadOffset);
    if (availablePayload < content.bytes.size()) {
        return false;
    }

    const auto payloadBegin = rawPacket.bytes.begin() + static_cast<std::ptrdiff_t>(parsedPacket.payloadOffset);
    const auto payloadEnd = payloadBegin + static_cast<std::ptrdiff_t>(availablePayload);
    return std::search(payloadBegin, payloadEnd, content.bytes.begin(), content.bytes.end()) != payloadEnd;
}

bool icmpMatches(const SignatureRule& rule, const models::ParsedPacket& parsedPacket) {
    if (!rule.icmpType.has_value() && !rule.icmpCode.has_value()) {
        return true;
    }

    if (!parsedPacket.icmp.has_value()) {
        return false;
    }

    if (rule.icmpType.has_value() && parsedPacket.icmp->type != *rule.icmpType) {
        return false;
    }

    if (rule.icmpCode.has_value() && parsedPacket.icmp->code != *rule.icmpCode) {
        return false;
    }

    return true;
}

bool ruleMatches(const SignatureRule& rule,
                 const models::RawPacket& rawPacket,
                 const models::ParsedPacket& parsedPacket) {
    if (!protocolMatches(rule.protocol, parsedPacket)) {
        return false;
    }

    const bool headerMatched = headerMatchesForward(rule, parsedPacket) ||
                               (rule.direction == RuleDirection::BiDirectional &&
                                headerMatchesReverse(rule, parsedPacket));
    if (!headerMatched) {
        return false;
    }

    if (!icmpMatches(rule, parsedPacket)) {
        return false;
    }

    if (rule.content.has_value() && !payloadMatches(*rule.content, rawPacket, parsedPacket)) {
        return false;
    }

    return true;
}

models::Alert buildAlert(const SignatureRule& rule, const models::ParsedPacket& parsedPacket) {
    models::Alert alert{};
    alert.timestamp = parsedPacket.metadata.timestamp;
    alert.engine = "signature";
    alert.signatureId = std::to_string(rule.sid) + ":" + std::to_string(rule.rev);
    alert.severity = rule.severity;
    alert.message = rule.message;
    alert.sourceAddress = sourceAddressOf(parsedPacket);
    alert.destinationAddress = destinationAddressOf(parsedPacket);
    return alert;
}

}  // namespace

SignatureDetectionEngine::SignatureDetectionEngine(std::vector<SignatureRule> rules)
    : rules_(std::move(rules)) {}

SignatureDetectionEngine SignatureDetectionEngine::fromRuleFile(const std::string& path) {
    RuleParser parser{};
    return SignatureDetectionEngine(parser.parseFile(path));
}

std::vector<models::Alert> SignatureDetectionEngine::inspect(const models::RawPacket& rawPacket,
                                                             const models::ParsedPacket& parsedPacket) {
    std::vector<models::Alert> alerts{};

    for (const auto& rule : rules_) {
        if (ruleMatches(rule, rawPacket, parsedPacket)) {
            alerts.push_back(buildAlert(rule, parsedPacket));
        }
    }

    return alerts;
}

std::size_t SignatureDetectionEngine::ruleCount() const noexcept {
    return rules_.size();
}

}  // namespace nids::detection
