#include "nids/logging/JsonLineLogger.hpp"

#include <algorithm>
#include <chrono>
#include <ctime>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace nids::logging {
namespace {

std::string escapeJson(std::string_view value) {
    std::ostringstream escaped;

    for (const char character : value) {
        switch (character) {
        case '\\':
            escaped << "\\\\";
            break;
        case '"':
            escaped << "\\\"";
            break;
        case '\b':
            escaped << "\\b";
            break;
        case '\f':
            escaped << "\\f";
            break;
        case '\n':
            escaped << "\\n";
            break;
        case '\r':
            escaped << "\\r";
            break;
        case '\t':
            escaped << "\\t";
            break;
        default:
            escaped << character;
            break;
        }
    }

    return escaped.str();
}

std::string formatTimestamp(const std::chrono::system_clock::time_point timePoint) {
    const auto seconds = std::chrono::time_point_cast<std::chrono::seconds>(timePoint);
    const auto milliseconds =
        std::chrono::duration_cast<std::chrono::milliseconds>(timePoint - seconds).count();
    const std::time_t rawTime = std::chrono::system_clock::to_time_t(timePoint);

    std::tm utcTime {};
#if defined(_WIN32)
    gmtime_s(&utcTime, &rawTime);
#else
    gmtime_r(&rawTime, &utcTime);
#endif

    std::ostringstream stream;
    stream << std::put_time(&utcTime, "%Y-%m-%dT%H:%M:%S")
           << '.'
           << std::setw(3)
           << std::setfill('0')
           << milliseconds
           << 'Z';
    return stream.str();
}

void appendFieldPrefix(std::ostringstream& stream, bool& first, std::string_view key) {
    if (!first) {
        stream << ',';
    }
    first = false;
    stream << '"' << key << "\":";
}

void appendStringField(std::ostringstream& stream, bool& first, std::string_view key, std::string_view value) {
    appendFieldPrefix(stream, first, key);
    stream << '"' << escapeJson(value) << '"';
}

template <typename T>
void appendNumberField(std::ostringstream& stream, bool& first, std::string_view key, const T value) {
    using NormalizedT = std::remove_cv_t<std::remove_reference_t<T>>;

    appendFieldPrefix(stream, first, key);
    if constexpr (std::is_integral_v<NormalizedT> &&
                  sizeof(NormalizedT) == 1U &&
                  !std::is_same_v<NormalizedT, bool>) {
        if constexpr (std::is_signed_v<NormalizedT>) {
            stream << static_cast<int>(value);
        } else {
            stream << static_cast<unsigned int>(value);
        }
    } else {
        stream << value;
    }
}

void appendBoolField(std::ostringstream& stream, bool& first, std::string_view key, const bool value) {
    appendFieldPrefix(stream, first, key);
    stream << (value ? "true" : "false");
}

void appendStringArrayField(std::ostringstream& stream,
                            bool& first,
                            std::string_view key,
                            const std::vector<std::string>& values) {
    appendFieldPrefix(stream, first, key);
    stream << '[';
    for (std::size_t index = 0; index < values.size(); ++index) {
        if (index != 0U) {
            stream << ',';
        }
        stream << '"' << escapeJson(values[index]) << '"';
    }
    stream << ']';
}

void appendUnsignedArrayField(std::ostringstream& stream,
                              bool& first,
                              std::string_view key,
                              const std::vector<std::uint16_t>& values) {
    appendFieldPrefix(stream, first, key);
    stream << '[';
    for (std::size_t index = 0; index < values.size(); ++index) {
        if (index != 0U) {
            stream << ',';
        }
        stream << values[index];
    }
    stream << ']';
}

std::string formatPayloadPreview(const models::RawPacket& rawPacket, const models::ParsedPacket& parsedPacket) {
    if (parsedPacket.payloadOffset >= rawPacket.bytes.size() || parsedPacket.payloadLength == 0U) {
        return {};
    }

    const std::size_t previewLength = std::min<std::size_t>(parsedPacket.payloadLength, 32U);
    const std::size_t availableLength =
        std::min<std::size_t>(previewLength, rawPacket.bytes.size() - parsedPacket.payloadOffset);

    std::ostringstream stream;
    stream << std::hex << std::setfill('0');

    for (std::size_t index = 0; index < availableLength; ++index) {
        if (index != 0U) {
            stream << ' ';
        }
        stream << std::setw(2)
               << static_cast<unsigned int>(rawPacket.bytes[parsedPacket.payloadOffset + index]);
    }

    return stream.str();
}

std::string formatTcpFlags(const std::uint8_t flags) {
    struct FlagEntry {
        std::uint8_t mask;
        const char* name;
    };

    constexpr FlagEntry flagEntries[] = {
        {0x01U, "fin"},
        {0x02U, "syn"},
        {0x04U, "rst"},
        {0x08U, "psh"},
        {0x10U, "ack"},
        {0x20U, "urg"},
        {0x40U, "ece"},
        {0x80U, "cwr"},
    };

    std::ostringstream stream;
    bool first = true;

    for (const auto& entry : flagEntries) {
        if ((flags & entry.mask) == 0U) {
            continue;
        }

        if (!first) {
            stream << ',';
        }
        first = false;
        stream << entry.name;
    }

    if (first) {
        return "none";
    }

    return stream.str();
}

}  // namespace

JsonLineLogger::JsonLineLogger(config::LoggingConfig config)
    : config_(std::move(config)) {
    const std::filesystem::path outputPath(config_.outputPath);
    if (outputPath.has_parent_path()) {
        std::filesystem::create_directories(outputPath.parent_path());
    }

    stream_.open(outputPath, std::ios::app);
    if (!stream_.is_open()) {
        throw std::runtime_error("Unable to open log output: " + config_.outputPath);
    }
}

void JsonLineLogger::logPacket(const models::RawPacket& rawPacket, const models::ParsedPacket& parsedPacket) {
    std::ostringstream json;
    bool first = true;
    json << '{';

    appendStringField(json, first, "event_type", "packet");
    appendStringField(json, first, "timestamp", formatTimestamp(parsedPacket.metadata.timestamp));
    appendStringField(json, first, "interface", parsedPacket.metadata.interfaceName);
    appendNumberField(json, first, "captured_length", parsedPacket.metadata.capturedLength);
    appendNumberField(json, first, "original_length", parsedPacket.metadata.originalLength);
    appendNumberField(json, first, "data_link_type", parsedPacket.metadata.dataLinkType);
    appendStringField(json, first, "link_type", models::toString(parsedPacket.linkType));
    appendStringField(json, first, "network_protocol", models::toString(parsedPacket.networkProtocol));
    appendStringField(json, first, "transport_protocol", models::toString(parsedPacket.transportProtocol));
    appendBoolField(json, first, "truncated", parsedPacket.truncated);
    appendNumberField(json, first, "payload_length", parsedPacket.payloadLength);

    if (parsedPacket.ethernet.has_value()) {
        appendStringField(json, first, "src_mac", parsedPacket.ethernet->sourceMac);
        appendStringField(json, first, "dst_mac", parsedPacket.ethernet->destinationMac);
        appendNumberField(json, first, "ether_type", parsedPacket.ethernet->etherType);
        appendUnsignedArrayField(json, first, "vlan_ids", parsedPacket.ethernet->vlanIds);
    }

    if (parsedPacket.ipv4.has_value()) {
        appendStringField(json, first, "src_ip", parsedPacket.ipv4->sourceAddress);
        appendStringField(json, first, "dst_ip", parsedPacket.ipv4->destinationAddress);
        appendNumberField(json, first, "ttl", parsedPacket.ipv4->ttl);
        appendNumberField(json, first, "ip_protocol", parsedPacket.ipv4->protocol);
        appendBoolField(json, first, "fragmented", parsedPacket.ipv4->fragmented);
    }

    if (parsedPacket.tcp.has_value()) {
        appendNumberField(json, first, "src_port", parsedPacket.tcp->sourcePort);
        appendNumberField(json, first, "dst_port", parsedPacket.tcp->destinationPort);
        appendStringField(json, first, "tcp_flags", formatTcpFlags(parsedPacket.tcp->flags));
    }

    if (parsedPacket.udp.has_value()) {
        appendNumberField(json, first, "src_port", parsedPacket.udp->sourcePort);
        appendNumberField(json, first, "dst_port", parsedPacket.udp->destinationPort);
        appendNumberField(json, first, "udp_length", parsedPacket.udp->length);
    }

    if (parsedPacket.icmp.has_value()) {
        appendNumberField(json, first, "icmp_type", parsedPacket.icmp->type);
        appendNumberField(json, first, "icmp_code", parsedPacket.icmp->code);
    }

    appendStringField(json, first, "payload_preview_hex", formatPayloadPreview(rawPacket, parsedPacket));
    appendStringArrayField(json, first, "warnings", parsedPacket.warnings);

    json << '}';
    writeLine(json.str());
}

void JsonLineLogger::logAlert(const models::Alert& alert) {
    std::ostringstream json;
    bool first = true;
    json << '{';

    appendStringField(json, first, "event_type", "alert");
    appendStringField(json, first, "timestamp", formatTimestamp(alert.timestamp));
    appendStringField(json, first, "engine", alert.engine);
    appendStringField(json, first, "signature_id", alert.signatureId);
    appendStringField(json, first, "severity", models::toString(alert.severity));
    appendStringField(json, first, "message", alert.message);

    if (alert.sourceAddress.has_value()) {
        appendStringField(json, first, "src_ip", *alert.sourceAddress);
    }
    if (alert.destinationAddress.has_value()) {
        appendStringField(json, first, "dst_ip", *alert.destinationAddress);
    }

    json << '}';
    writeLine(json.str());
}

void JsonLineLogger::logSystemEvent(const LogSeverity severity,
                                    std::string_view component,
                                    std::string_view message) {
    std::ostringstream json;
    bool first = true;
    json << '{';

    appendStringField(json, first, "event_type", "system");
    appendStringField(json, first, "timestamp", formatTimestamp(std::chrono::system_clock::now()));
    appendStringField(json, first, "severity", toString(severity));
    appendStringField(json, first, "component", component);
    appendStringField(json, first, "message", message);

    json << '}';
    writeLine(json.str());
}

void JsonLineLogger::writeLine(const std::string& line) {
    std::lock_guard<std::mutex> guard(mutex_);

    stream_ << line << '\n';
    stream_.flush();

    if (config_.mirrorToStdout) {
        std::cout << line << '\n';
    }
}

}  // namespace nids::logging
