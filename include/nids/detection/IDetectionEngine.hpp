#pragma once

#include <vector>

#include "nids/models/Packet.hpp"
#include "nids/models/Signal.hpp"

namespace nids::detection {

class IDetectionEngine {
public:
    virtual ~IDetectionEngine() = default;
    virtual std::vector<models::Alert> inspect(const models::RawPacket& rawPacket,
                                               const models::ParsedPacket& parsedPacket) = 0;
};

class NullDetectionEngine final : public IDetectionEngine {
public:
    std::vector<models::Alert> inspect(const models::RawPacket&,
                                       const models::ParsedPacket&) override {
        return {};
    }
};

}  // namespace nids::detection

