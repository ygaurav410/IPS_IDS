#include <cassert>
#include <chrono>
#include <cstdint>
#include <iostream>
#include <vector>

#include "nids/models/Packet.hpp"
#include "nids/parsing/PacketParser.hpp"

int main() {
    nids::models::RawPacket rawPacket{};
    rawPacket.metadata.timestamp = std::chrono::system_clock::now();
    rawPacket.metadata.interfaceName = "test0";
    rawPacket.metadata.capturedLength = 54;
    rawPacket.metadata.originalLength = 54;
    rawPacket.metadata.dataLinkType = 1;
    rawPacket.bytes = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0x08, 0x00,
        0x45, 0x00, 0x00, 0x28, 0x12, 0x34, 0x40, 0x00,
        0x40, 0x06, 0x00, 0x00,
        0xc0, 0xa8, 0x01, 0x0a,
        0xc0, 0xa8, 0x01, 0x01,
        0xd4, 0x31, 0x00, 0x50,
        0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00,
        0x50, 0x02, 0xfa, 0xf0, 0x00, 0x00, 0x00, 0x00,
    };

    nids::parsing::PacketParser parser{};
    const nids::models::ParsedPacket parsedPacket = parser.parse(rawPacket);

    assert(parsedPacket.linkType == nids::models::LinkType::Ethernet);
    assert(parsedPacket.networkProtocol == nids::models::NetworkProtocol::IPv4);
    assert(parsedPacket.transportProtocol == nids::models::TransportProtocol::TCP);
    assert(parsedPacket.ethernet.has_value());
    assert(parsedPacket.ipv4.has_value());
    assert(parsedPacket.tcp.has_value());
    assert(parsedPacket.ipv4->sourceAddress == "192.168.1.10");
    assert(parsedPacket.ipv4->destinationAddress == "192.168.1.1");
    assert(parsedPacket.tcp->sourcePort == 54321);
    assert(parsedPacket.tcp->destinationPort == 80);
    assert(parsedPacket.payloadLength == 0);
    assert(!parsedPacket.truncated);

    nids::models::RawPacket shortPacket{};
    shortPacket.metadata.dataLinkType = 1;
    shortPacket.bytes = {0x00, 0x11, 0x22, 0x33};

    const nids::models::ParsedPacket truncatedPacket = parser.parse(shortPacket);
    assert(truncatedPacket.truncated);
    assert(!truncatedPacket.warnings.empty());

    std::cout << "packet_parser_smoke passed\n";
    return 0;
}
