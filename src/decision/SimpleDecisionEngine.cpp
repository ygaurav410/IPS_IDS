#include "nids/decision/SimpleDecisionEngine.hpp"

#include <chrono>

namespace nids::decision {
namespace {

int severityRank(const models::AlertSeverity severity) {
    switch (severity) {
    case models::AlertSeverity::Critical:
        return 5;
    case models::AlertSeverity::High:
        return 4;
    case models::AlertSeverity::Medium:
        return 3;
    case models::AlertSeverity::Low:
        return 2;
    case models::AlertSeverity::Info:
    default:
        return 1;
    }
}

const models::Alert* choosePrimaryAlert(const std::vector<models::Alert>& alerts) {
    if (alerts.empty()) {
        return nullptr;
    }

    const models::Alert* selected = &alerts.front();
    for (const auto& alert : alerts) {
        if (severityRank(alert.severity) > severityRank(selected->severity)) {
            selected = &alert;
        }
    }

    return selected;
}

}  // namespace

models::Decision SimpleDecisionEngine::decide(const std::vector<models::Alert>& alerts,
                                              const config::PreventionConfig& preventionConfig) const {
    models::Decision decision{};
    decision.timestamp = std::chrono::system_clock::now();

    const models::Alert* primaryAlert = choosePrimaryAlert(alerts);
    if (primaryAlert == nullptr) {
        decision.action = models::DecisionAction::Allow;
        decision.reason = "No alerts emitted by detection engine";
        return decision;
    }

    if (primaryAlert->sourceAddress.has_value()) {
        decision.subjectAddress = primaryAlert->sourceAddress;
    } else if (primaryAlert->destinationAddress.has_value()) {
        decision.subjectAddress = primaryAlert->destinationAddress;
    }

    if (!preventionConfig.enabled) {
        decision.action = models::DecisionAction::AlertOnly;
        decision.reason = "Alert generated, prevention disabled";
        return decision;
    }

    if (preventionConfig.failSafeMode) {
        decision.action = models::DecisionAction::BlockCandidate;
        decision.reason = "Fail-safe mode active, block requires manual confirmation";
        return decision;
    }

    if (preventionConfig.blockingMode == config::BlockingMode::Manual) {
        decision.action = models::DecisionAction::BlockCandidate;
        decision.reason = "Manual block mode selected";
        return decision;
    }

    decision.action = models::DecisionAction::Block;
    decision.reason = "Automatic block approved by policy";
    return decision;
}

}  // namespace nids::decision

