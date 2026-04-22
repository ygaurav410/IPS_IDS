#pragma once

#include <memory>
#include <vector>

#include "nids/detection/IDetectionEngine.hpp"

namespace nids::detection {

class CompositeDetectionEngine final : public IDetectionEngine {
public:
    void addEngine(std::unique_ptr<IDetectionEngine> engine);

    std::vector<models::Alert> inspect(const models::RawPacket& rawPacket,
                                       const models::ParsedPacket& parsedPacket) override;

    std::size_t engineCount() const noexcept;

private:
    std::vector<std::unique_ptr<IDetectionEngine>> engines_{};
};

}  // namespace nids::detection
