#include "nids/detection/CompositeDetectionEngine.hpp"

#include <utility>

namespace nids::detection {

void CompositeDetectionEngine::addEngine(std::unique_ptr<IDetectionEngine> engine) {
    if (engine != nullptr) {
        engines_.push_back(std::move(engine));
    }
}

std::vector<models::Alert> CompositeDetectionEngine::inspect(const models::RawPacket& rawPacket,
                                                             const models::ParsedPacket& parsedPacket) {
    std::vector<models::Alert> alerts{};

    for (const auto& engine : engines_) {
        std::vector<models::Alert> engineAlerts = engine->inspect(rawPacket, parsedPacket);
        alerts.insert(alerts.end(),
                      std::make_move_iterator(engineAlerts.begin()),
                      std::make_move_iterator(engineAlerts.end()));
    }

    return alerts;
}

std::size_t CompositeDetectionEngine::engineCount() const noexcept {
    return engines_.size();
}

}  // namespace nids::detection
