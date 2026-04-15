#include "nids/pipeline/PacketPipeline.hpp"

#include <string>
#include <vector>

namespace nids::pipeline {

PacketPipeline::PacketPipeline(parsing::IPacketParser& parser,
                               detection::IDetectionEngine& detectionEngine,
                               decision::IDecisionEngine& decisionEngine,
                               prevention::IPreventionController& preventionController,
                               logging::ILogger& logger,
                               const config::RuntimeConfig& runtimeConfig)
    : parser_(parser),
      detectionEngine_(detectionEngine),
      decisionEngine_(decisionEngine),
      preventionController_(preventionController),
      logger_(logger),
      runtimeConfig_(runtimeConfig) {}

void PacketPipeline::consume(models::RawPacket packet) {
    const models::ParsedPacket parsedPacket = parser_.parse(packet);
    logger_.logPacket(packet, parsedPacket);

    const std::vector<models::Alert> alerts = detectionEngine_.inspect(packet, parsedPacket);
    for (const auto& alert : alerts) {
        logger_.logAlert(alert);
    }

    if (!alerts.empty()) {
        const models::Decision decision = decisionEngine_.decide(alerts, runtimeConfig_.prevention);

        switch (decision.action) {
        case models::DecisionAction::AlertOnly:
            logger_.logSystemEvent(logging::LogSeverity::Info, "decision", decision.reason);
            break;
        case models::DecisionAction::BlockCandidate:
            logger_.logSystemEvent(logging::LogSeverity::Warning, "decision", decision.reason);
            break;
        case models::DecisionAction::Block:
            logger_.logSystemEvent(logging::LogSeverity::Warning, "decision", decision.reason);
            if (!preventionController_.apply(decision)) {
                logger_.logSystemEvent(logging::LogSeverity::Error,
                                       "prevention",
                                       "Prevention controller failed to apply decision");
            }
            break;
        case models::DecisionAction::Allow:
        default:
            break;
        }
    }

    processedPackets_.fetch_add(1, std::memory_order_relaxed);
}

std::uint64_t PacketPipeline::processedPackets() const noexcept {
    return processedPackets_.load(std::memory_order_relaxed);
}

}  // namespace nids::pipeline

