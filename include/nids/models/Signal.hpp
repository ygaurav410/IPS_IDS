#pragma once

#include <chrono>
#include <optional>
#include <string>
#include <string_view>

namespace nids::models {

enum class AlertSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical
};

enum class DecisionAction {
    Allow,
    AlertOnly,
    BlockCandidate,
    Block
};

struct Alert {
    std::chrono::system_clock::time_point timestamp{};
    std::string engine{};
    std::string signatureId{};
    AlertSeverity severity{AlertSeverity::Info};
    std::string message{};
    std::optional<std::string> sourceAddress{};
    std::optional<std::string> destinationAddress{};
};

struct Decision {
    std::chrono::system_clock::time_point timestamp{};
    DecisionAction action{DecisionAction::Allow};
    std::string reason{};
    std::optional<std::string> subjectAddress{};
};

inline std::string_view toString(const AlertSeverity value) {
    switch (value) {
    case AlertSeverity::Info:
        return "info";
    case AlertSeverity::Low:
        return "low";
    case AlertSeverity::Medium:
        return "medium";
    case AlertSeverity::High:
        return "high";
    case AlertSeverity::Critical:
        return "critical";
    default:
        return "info";
    }
}

inline std::string_view toString(const DecisionAction value) {
    switch (value) {
    case DecisionAction::Allow:
        return "allow";
    case DecisionAction::AlertOnly:
        return "alert_only";
    case DecisionAction::BlockCandidate:
        return "block_candidate";
    case DecisionAction::Block:
        return "block";
    default:
        return "allow";
    }
}

}  // namespace nids::models

