#pragma once

#include <string>
#include <vector>

#include "nids/detection/IDetectionEngine.hpp"
#include "nids/detection/SignatureRule.hpp"

namespace nids::detection {

class SignatureDetectionEngine final : public IDetectionEngine {
public:
    SignatureDetectionEngine() = default;
    explicit SignatureDetectionEngine(std::vector<SignatureRule> rules);

    static SignatureDetectionEngine fromRuleFile(const std::string& path);

    std::vector<models::Alert> inspect(const models::RawPacket& rawPacket,
                                       const models::ParsedPacket& parsedPacket) override;

    std::size_t ruleCount() const noexcept;

private:
    std::vector<SignatureRule> rules_{};
};

}  // namespace nids::detection
