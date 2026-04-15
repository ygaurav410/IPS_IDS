#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace nids::models {

enum class LinkType {
    Unknown,
    Ethernet
};

enum class NetworkProtocol {
    Unknown,
    IPv4,
    IPv6,
    Arp
};

enum class TransportProtocol {
    Unknown,
    TCP,
    UDP,
    ICMP,
    Other
};

struct PacketMetadata {
    std::chrono::system_clock::time_point timestamp{};
    std::string interfaceName{};
    std::uint32_t capturedLength{0};
    std::uint32_t originalLength{0};
    int dataLinkType{0};
};

struct RawPacket {
    PacketMetadata metadata{};
    std::vector<std::uint8_t> bytes{};
};

struct EthernetHeader {
    std::string destinationMac{};
    std::string sourceMac{};
    std::uint16_t etherType{0};
    std::vector<std::uint16_t> vlanIds{};
};

struct IPv4Header {
    std::string sourceAddress{};
    std::string destinationAddress{};
    std::uint8_t ttl{0};
    std::uint8_t protocol{0};
    std::uint8_t headerLength{0};
    std::uint16_t totalLength{0};
    bool fragmented{false};
};

struct TcpHeader {
    std::uint16_t sourcePort{0};
    std::uint16_t destinationPort{0};
    std::uint32_t sequenceNumber{0};
    std::uint32_t acknowledgementNumber{0};
    std::uint8_t dataOffset{0};
    std::uint8_t flags{0};
};

struct UdpHeader {
    std::uint16_t sourcePort{0};
    std::uint16_t destinationPort{0};
    std::uint16_t length{0};
};

struct IcmpHeader {
    std::uint8_t type{0};
    std::uint8_t code{0};
};

struct ParsedPacket {
    PacketMetadata metadata{};
    LinkType linkType{LinkType::Unknown};
    NetworkProtocol networkProtocol{NetworkProtocol::Unknown};
    TransportProtocol transportProtocol{TransportProtocol::Unknown};
    std::optional<EthernetHeader> ethernet{};
    std::optional<IPv4Header> ipv4{};
    std::optional<TcpHeader> tcp{};
    std::optional<UdpHeader> udp{};
    std::optional<IcmpHeader> icmp{};
    std::size_t payloadOffset{0};
    std::size_t payloadLength{0};
    bool truncated{false};
    std::vector<std::string> warnings{};
};

inline std::string_view toString(const LinkType value) {
    switch (value) {
    case LinkType::Ethernet:
        return "ethernet";
    case LinkType::Unknown:
    default:
        return "unknown";
    }
}

inline std::string_view toString(const NetworkProtocol value) {
    switch (value) {
    case NetworkProtocol::IPv4:
        return "ipv4";
    case NetworkProtocol::IPv6:
        return "ipv6";
    case NetworkProtocol::Arp:
        return "arp";
    case NetworkProtocol::Unknown:
    default:
        return "unknown";
    }
}

inline std::string_view toString(const TransportProtocol value) {
    switch (value) {
    case TransportProtocol::TCP:
        return "tcp";
    case TransportProtocol::UDP:
        return "udp";
    case TransportProtocol::ICMP:
        return "icmp";
    case TransportProtocol::Other:
        return "other";
    case TransportProtocol::Unknown:
    default:
        return "unknown";
    }
}

}  // namespace nids::models

