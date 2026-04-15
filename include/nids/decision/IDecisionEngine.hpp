#pragma once

#include <vector>

#include "nids/config/RuntimeConfig.hpp"
#include "nids/models/Signal.hpp"

namespace nids::decision {

class IDecisionEngine {
public:
    virtual ~IDecisionEngine() = default;
    virtual models::Decision decide(const std::vector<models::Alert>& alerts,
                                    const config::PreventionConfig& preventionConfig) const = 0;
};

}  // namespace nids::decision

