#pragma once

#include "nids/models/Signal.hpp"

namespace nids::prevention {

class IPreventionController {
public:
    virtual ~IPreventionController() = default;
    virtual bool apply(const models::Decision& decision) = 0;
};

}  // namespace nids::prevention

