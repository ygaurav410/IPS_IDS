#pragma once

#include "nids/decision/IDecisionEngine.hpp"

namespace nids::decision {

class SimpleDecisionEngine final : public IDecisionEngine {
public:
    models::Decision decide(const std::vector<models::Alert>& alerts,
                            const config::PreventionConfig& preventionConfig) const override;
};

}  // namespace nids::decision

