#include <cassert>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>

#include "nids/config/RuntimeConfig.hpp"
#include "nids/logging/JsonLineLogger.hpp"
#include "nids/models/Packet.hpp"

int main() {
    const auto uniqueId =
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count();
    const std::filesystem::path outputPath =
        std::filesystem::temp_directory_path() /
        ("json_line_logger_smoke_" + std::to_string(uniqueId) + ".jsonl");

    nids::config::LoggingConfig loggingConfig{};
    loggingConfig.outputPath = outputPath.string();
    loggingConfig.mirrorToStdout = false;

    {
        nids::logging::JsonLineLogger logger(loggingConfig);

        nids::models::RawPacket rawPacket{};
        rawPacket.metadata.timestamp = std::chrono::system_clock::now();
        rawPacket.metadata.interfaceName = "test0";
        rawPacket.metadata.capturedLength = 32;
        rawPacket.metadata.originalLength = 32;
        rawPacket.metadata.dataLinkType = 1;
        rawPacket.bytes = {0xde, 0xad, 0xbe, 0xef};

        nids::models::ParsedPacket parsedPacket{};
        parsedPacket.metadata = rawPacket.metadata;
        parsedPacket.linkType = nids::models::LinkType::Ethernet;
        parsedPacket.networkProtocol = nids::models::NetworkProtocol::IPv4;
        parsedPacket.transportProtocol = nids::models::TransportProtocol::ICMP;
        parsedPacket.payloadOffset = 0;
        parsedPacket.payloadLength = rawPacket.bytes.size();

        nids::models::IPv4Header ipv4{};
        ipv4.sourceAddress = "10.0.0.1";
        ipv4.destinationAddress = "10.0.0.2";
        ipv4.ttl = 64;
        ipv4.protocol = 1;
        parsedPacket.ipv4 = ipv4;

        nids::models::IcmpHeader icmp{};
        icmp.type = 8;
        icmp.code = 0;
        parsedPacket.icmp = icmp;

        logger.logPacket(rawPacket, parsedPacket);
    }

    std::ifstream stream(outputPath);
    const std::string content((std::istreambuf_iterator<char>(stream)), std::istreambuf_iterator<char>());
    stream.close();

    assert(content.find("\"ttl\":64") != std::string::npos);
    assert(content.find("\"ip_protocol\":1") != std::string::npos);
    assert(content.find("\"icmp_type\":8") != std::string::npos);
    assert(content.find("\"icmp_code\":0") != std::string::npos);

    return 0;
}
