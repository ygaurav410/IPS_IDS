#include <cassert>
#include <string>
#include <vector>

#include "nids/detection/RuleParser.hpp"

int main() {
    const std::string rules = R"RULES(
# comment line
alert tcp any any -> any 80 (msg:"HTTP request observed"; sid:1000001; rev:2; severity:medium; content:"GET |2f|";)
alert icmp any any <> any any (msg:"ICMP echo observed"; sid:1000002; rev:1; severity:low; itype:8; icode:0; content:"Dragon";)
)RULES";

    nids::detection::RuleParser parser{};
    const std::vector<nids::detection::SignatureRule> parsedRules = parser.parseText(rules);

    assert(parsedRules.size() == 2U);

    assert(parsedRules[0].sid == 1000001U);
    assert(parsedRules[0].rev == 2U);
    assert(parsedRules[0].message == "HTTP request observed");
    assert(parsedRules[0].content.has_value());
    assert(parsedRules[0].content->bytes.size() == 5U);
    assert(parsedRules[0].content->bytes[4] == 0x2fU);

    assert(parsedRules[1].direction == nids::detection::RuleDirection::BiDirectional);
    assert(parsedRules[1].icmpType.has_value());
    assert(parsedRules[1].icmpCode.has_value());
    assert(*parsedRules[1].icmpType == 8U);
    assert(*parsedRules[1].icmpCode == 0U);
    assert(parsedRules[1].content.has_value());
    assert(parsedRules[1].content->bytes.size() == 6U);

    return 0;
}
