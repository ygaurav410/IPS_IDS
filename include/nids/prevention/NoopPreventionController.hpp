#pragma once

#include "nids/prevention/IPreventionController.hpp"

namespace nids::prevention {

class NoopPreventionController final : public IPreventionController {
public:
    bool apply(const models::Decision&) override {
        return true;
    }
};

}  // namespace nids::prevention

