#pragma once

#include <fstream>
#include <mutex>
#include <string>

#include "nids/config/RuntimeConfig.hpp"
#include "nids/logging/ILogger.hpp"

namespace nids::logging {

class JsonLineLogger final : public ILogger {
public:
    explicit JsonLineLogger(config::LoggingConfig config);

    void logPacket(const models::RawPacket& rawPacket, const models::ParsedPacket& parsedPacket) override;
    void logAlert(const models::Alert& alert) override;
    void logSystemEvent(LogSeverity severity, std::string_view component, std::string_view message) override;

private:
    void writeLine(const std::string& line);

    config::LoggingConfig config_{};
    std::ofstream stream_{};
    std::mutex mutex_{};
};

}  // namespace nids::logging

