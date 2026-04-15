#include "nids/parsing/PacketParser.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <iomanip>
#include <sstream>
#include <string>

namespace nids::parsing {
namespace {

constexpr int kDltEthernet = 1;
constexpr std::size_t kEthernetHeaderLength = 14;
constexpr std::uint16_t kEtherTypeIpv4 = 0x0800;
constexpr std::uint16_t kEtherTypeIpv6 = 0x86DD;
constexpr std::uint16_t kEtherTypeArp = 0x0806;

bool isVlanEtherType(const std::uint16_t etherType) {
    return etherType == 0x8100 || etherType == 0x88A8 || etherType == 0x9100;
}

std::uint16_t readUint16(const std::vector<std::uint8_t>& bytes, const std::size_t offset) {
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(bytes[offset]) << 8U) |
                                      static_cast<std::uint16_t>(bytes[offset + 1]));
}

std::uint32_t readUint32(const std::vector<std::uint8_t>& bytes, const std::size_t offset) {
    return (static_cast<std::uint32_t>(bytes[offset]) << 24U) |
           (static_cast<std::uint32_t>(bytes[offset + 1]) << 16U) |
           (static_cast<std::uint32_t>(bytes[offset + 2]) << 8U) |
           static_cast<std::uint32_t>(bytes[offset + 3]);
}

std::string formatMac(const std::uint8_t* address) {
    std::ostringstream stream;
    stream << std::hex << std::setfill('0');

    for (int index = 0; index < 6; ++index) {
        if (index != 0) {
            stream << ':';
        }
        stream << std::setw(2) << static_cast<int>(address[index]);
    }

    return stream.str();
}

std::string formatIpv4(const std::uint8_t* address) {
    return std::to_string(address[0]) + "." + std::to_string(address[1]) + "." +
           std::to_string(address[2]) + "." + std::to_string(address[3]);
}

void addWarning(models::ParsedPacket& parsedPacket, const std::string& message) {
    parsedPacket.warnings.push_back(message);
}

}  // namespace

models::ParsedPacket PacketParser::parse(const models::RawPacket& packet) const {
    models::ParsedPacket parsedPacket{};
    parsedPacket.metadata = packet.metadata;

    const auto& bytes = packet.bytes;

    if (packet.metadata.dataLinkType != kDltEthernet) {
        addWarning(parsedPacket,
                   "Unsupported data link type: " + std::to_string(packet.metadata.dataLinkType));
        return parsedPacket;
    }

    parsedPacket.linkType = models::LinkType::Ethernet;

    if (bytes.size() < kEthernetHeaderLength) {
        parsedPacket.truncated = true;
        addWarning(parsedPacket, "Packet smaller than Ethernet header");
        return parsedPacket;
    }

    models::EthernetHeader ethernet{};
    ethernet.destinationMac = formatMac(bytes.data());
    ethernet.sourceMac = formatMac(bytes.data() + 6);

    std::size_t cursor = 12;
    std::uint16_t etherType = readUint16(bytes, cursor);
    cursor += 2;

    for (int tagCount = 0; isVlanEtherType(etherType) && tagCount < 2; ++tagCount) {
        if (bytes.size() < cursor + 4) {
            parsedPacket.truncated = true;
            addWarning(parsedPacket, "Truncated VLAN header");
            ethernet.etherType = etherType;
            parsedPacket.ethernet = ethernet;
            return parsedPacket;
        }

        ethernet.vlanIds.push_back(static_cast<std::uint16_t>(readUint16(bytes, cursor) & 0x0FFFU));
        cursor += 2;
        etherType = readUint16(bytes, cursor);
        cursor += 2;
    }

    ethernet.etherType = etherType;
    parsedPacket.ethernet = ethernet;

    if (etherType == kEtherTypeIpv6) {
        parsedPacket.networkProtocol = models::NetworkProtocol::IPv6;
        addWarning(parsedPacket, "IPv6 parsing not implemented in Phase 1");
        return parsedPacket;
    }

    if (etherType == kEtherTypeArp) {
        parsedPacket.networkProtocol = models::NetworkProtocol::Arp;
        return parsedPacket;
    }

    if (etherType != kEtherTypeIpv4) {
        addWarning(parsedPacket, "Unsupported EtherType: " + std::to_string(etherType));
        return parsedPacket;
    }

    parsedPacket.networkProtocol = models::NetworkProtocol::IPv4;

    if (bytes.size() < cursor + 20) {
        parsedPacket.truncated = true;
        addWarning(parsedPacket, "Packet smaller than minimum IPv4 header");
        return parsedPacket;
    }

    const std::uint8_t versionAndHeaderLength = bytes[cursor];
    const std::uint8_t version = static_cast<std::uint8_t>(versionAndHeaderLength >> 4U);
    const std::uint8_t headerLength = static_cast<std::uint8_t>((versionAndHeaderLength & 0x0FU) * 4U);

    if (version != 4U) {
        addWarning(parsedPacket, "EtherType indicated IPv4 but version field was not 4");
        return parsedPacket;
    }

    if (headerLength < 20U) {
        addWarning(parsedPacket, "IPv4 header length smaller than minimum");
        return parsedPacket;
    }

    if (bytes.size() < cursor + headerLength) {
        parsedPacket.truncated = true;
        addWarning(parsedPacket, "Truncated IPv4 header with options");
        return parsedPacket;
    }

    const std::uint16_t totalLength = readUint16(bytes, cursor + 2);
    if (totalLength < headerLength) {
        addWarning(parsedPacket, "IPv4 total length smaller than header length");
        return parsedPacket;
    }

    const std::uint16_t flagsAndOffset = readUint16(bytes, cursor + 6);
    const std::uint16_t fragmentOffset = static_cast<std::uint16_t>(flagsAndOffset & 0x1FFFU);
    const bool moreFragments = (flagsAndOffset & 0x2000U) != 0U;

    models::IPv4Header ipv4{};
    ipv4.sourceAddress = formatIpv4(bytes.data() + cursor + 12);
    ipv4.destinationAddress = formatIpv4(bytes.data() + cursor + 16);
    ipv4.ttl = bytes[cursor + 8];
    ipv4.protocol = bytes[cursor + 9];
    ipv4.headerLength = headerLength;
    ipv4.totalLength = totalLength;
    ipv4.fragmented = moreFragments || fragmentOffset != 0U;
    parsedPacket.ipv4 = ipv4;

    const std::size_t availableNetworkBytes = bytes.size() - cursor;
    const std::size_t boundedNetworkBytes = std::min<std::size_t>(availableNetworkBytes, totalLength);

    if (availableNetworkBytes < totalLength) {
        parsedPacket.truncated = true;
        addWarning(parsedPacket, "Packet truncated relative to IPv4 total length");
    }

    const std::size_t transportOffset = cursor + headerLength;
    const std::size_t transportLength =
        boundedNetworkBytes > headerLength ? boundedNetworkBytes - headerLength : 0U;

    if (transportLength == 0U) {
        return parsedPacket;
    }

    if (fragmentOffset != 0U) {
        addWarning(parsedPacket, "Non-initial IPv4 fragment transport parsing skipped");
        return parsedPacket;
    }

    if (ipv4.protocol == 6U) {
        parsedPacket.transportProtocol = models::TransportProtocol::TCP;

        if (transportLength < 20U) {
            parsedPacket.truncated = true;
            addWarning(parsedPacket, "TCP segment smaller than minimum header");
            return parsedPacket;
        }

        models::TcpHeader tcp{};
        tcp.sourcePort = readUint16(bytes, transportOffset);
        tcp.destinationPort = readUint16(bytes, transportOffset + 2);
        tcp.sequenceNumber = readUint32(bytes, transportOffset + 4);
        tcp.acknowledgementNumber = readUint32(bytes, transportOffset + 8);
        tcp.dataOffset = static_cast<std::uint8_t>(((bytes[transportOffset + 12] >> 4U) & 0x0FU) * 4U);
        tcp.flags = bytes[transportOffset + 13];
        parsedPacket.tcp = tcp;

        if (tcp.dataOffset < 20U || transportLength < tcp.dataOffset) {
            parsedPacket.truncated = true;
            addWarning(parsedPacket, "Invalid TCP data offset");
            return parsedPacket;
        }

        parsedPacket.payloadOffset = transportOffset + tcp.dataOffset;
        parsedPacket.payloadLength = transportLength - tcp.dataOffset;
        return parsedPacket;
    }

    if (ipv4.protocol == 17U) {
        parsedPacket.transportProtocol = models::TransportProtocol::UDP;

        if (transportLength < 8U) {
            parsedPacket.truncated = true;
            addWarning(parsedPacket, "UDP datagram smaller than minimum header");
            return parsedPacket;
        }

        models::UdpHeader udp{};
        udp.sourcePort = readUint16(bytes, transportOffset);
        udp.destinationPort = readUint16(bytes, transportOffset + 2);
        udp.length = readUint16(bytes, transportOffset + 4);
        parsedPacket.udp = udp;

        if (udp.length < 8U) {
            addWarning(parsedPacket, "Invalid UDP length");
            return parsedPacket;
        }

        const std::size_t boundedUdpLength = std::min<std::size_t>(transportLength, udp.length);
        parsedPacket.payloadOffset = transportOffset + 8U;
        parsedPacket.payloadLength = boundedUdpLength - 8U;
        return parsedPacket;
    }

    if (ipv4.protocol == 1U) {
        parsedPacket.transportProtocol = models::TransportProtocol::ICMP;

        if (transportLength < 4U) {
            parsedPacket.truncated = true;
            addWarning(parsedPacket, "ICMP packet smaller than minimum header");
            return parsedPacket;
        }

        models::IcmpHeader icmp{};
        icmp.type = bytes[transportOffset];
        icmp.code = bytes[transportOffset + 1];
        parsedPacket.icmp = icmp;
        parsedPacket.payloadOffset = transportOffset + 4U;
        parsedPacket.payloadLength = transportLength - 4U;
        return parsedPacket;
    }

    parsedPacket.transportProtocol = models::TransportProtocol::Other;
    parsedPacket.payloadOffset = transportOffset;
    parsedPacket.payloadLength = transportLength;
    addWarning(parsedPacket, "Unsupported IPv4 transport protocol: " + std::to_string(ipv4.protocol));
    return parsedPacket;
}

}  // namespace nids::parsing
