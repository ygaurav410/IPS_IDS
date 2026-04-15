#pragma once

#include <string_view>

#include "nids/models/Packet.hpp"
#include "nids/models/Signal.hpp"

namespace nids::logging {

enum class LogSeverity {
    Debug,
    Info,
    Warning,
    Error,
    Critical
};

class ILogger {
public:
    virtual ~ILogger() = default;

    virtual void logPacket(const models::RawPacket& rawPacket, const models::ParsedPacket& parsedPacket) = 0;
    virtual void logAlert(const models::Alert& alert) = 0;
    virtual void logSystemEvent(LogSeverity severity, std::string_view component, std::string_view message) = 0;
};

inline std::string_view toString(const LogSeverity severity) {
    switch (severity) {
    case LogSeverity::Debug:
        return "debug";
    case LogSeverity::Info:
        return "info";
    case LogSeverity::Warning:
        return "warning";
    case LogSeverity::Error:
        return "error";
    case LogSeverity::Critical:
        return "critical";
    default:
        return "info";
    }
}

}  // namespace nids::logging

