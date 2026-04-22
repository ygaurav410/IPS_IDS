#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "nids/models/Signal.hpp"

namespace nids::detection {

enum class RuleAction {
    Alert
};

enum class RuleProtocol {
    Any,
    IP,
    TCP,
    UDP,
    ICMP
};

enum class RuleDirection {
    UniDirectional,
    BiDirectional
};

struct AddressPattern {
    bool any{true};
    std::string ipv4Address{};
};

struct PortPattern {
    bool any{true};
    std::uint16_t port{0};
};

struct ContentPattern {
    std::vector<std::uint8_t> bytes{};
};

struct SignatureRule {
    RuleAction action{RuleAction::Alert};
    RuleProtocol protocol{RuleProtocol::Any};
    RuleDirection direction{RuleDirection::UniDirectional};
    AddressPattern sourceAddress{};
    PortPattern sourcePort{};
    AddressPattern destinationAddress{};
    PortPattern destinationPort{};
    std::string message{};
    std::uint64_t sid{0};
    std::uint32_t rev{1};
    models::AlertSeverity severity{models::AlertSeverity::Medium};
    std::optional<std::uint8_t> icmpType{};
    std::optional<std::uint8_t> icmpCode{};
    std::optional<ContentPattern> content{};
};

}  // namespace nids::detection
