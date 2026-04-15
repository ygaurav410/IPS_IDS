#pragma once

#include <atomic>

#include "nids/config/RuntimeConfig.hpp"
#include "nids/decision/IDecisionEngine.hpp"
#include "nids/detection/IDetectionEngine.hpp"
#include "nids/logging/ILogger.hpp"
#include "nids/parsing/PacketParser.hpp"
#include "nids/pipeline/IPacketSink.hpp"
#include "nids/prevention/IPreventionController.hpp"

namespace nids::pipeline {

class PacketPipeline final : public IPacketSink {
public:
    PacketPipeline(parsing::IPacketParser& parser,
                   detection::IDetectionEngine& detectionEngine,
                   decision::IDecisionEngine& decisionEngine,
                   prevention::IPreventionController& preventionController,
                   logging::ILogger& logger,
                   const config::RuntimeConfig& runtimeConfig);

    void consume(models::RawPacket packet) override;
    std::uint64_t processedPackets() const noexcept;

private:
    parsing::IPacketParser& parser_;
    detection::IDetectionEngine& detectionEngine_;
    decision::IDecisionEngine& decisionEngine_;
    prevention::IPreventionController& preventionController_;
    logging::ILogger& logger_;
    const config::RuntimeConfig& runtimeConfig_;
    std::atomic<std::uint64_t> processedPackets_{0};
};

}  // namespace nids::pipeline

