#pragma once

#include <string>
#include <string_view>
#include <vector>

#include "nids/detection/SignatureRule.hpp"

namespace nids::detection {

class RuleParser {
public:
    std::vector<SignatureRule> parseFile(const std::string& path) const;
    std::vector<SignatureRule> parseText(std::string_view text) const;
};

}  // namespace nids::detection
