#pragma once

#include <chrono>
#include <deque>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "nids/config/RuntimeConfig.hpp"
#include "nids/detection/IDetectionEngine.hpp"

namespace nids::detection {

class AnomalyDetectionEngine final : public IDetectionEngine {
public:
    explicit AnomalyDetectionEngine(config::DetectionConfig config);

    std::vector<models::Alert> inspect(const models::RawPacket& rawPacket,
                                       const models::ParsedPacket& parsedPacket) override;

private:
    struct SourceState {
        std::deque<std::chrono::system_clock::time_point> packetTimes{};
        std::deque<std::pair<std::chrono::system_clock::time_point, std::uint16_t>> synPortAttempts{};
        std::chrono::system_clock::time_point lastPortScanAlert{};
        std::chrono::system_clock::time_point lastTrafficSpikeAlert{};
    };

    config::DetectionConfig config_{};
    std::unordered_map<std::string, SourceState> sourceStates_{};
};

}  // namespace nids::detection
