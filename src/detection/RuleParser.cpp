#include "nids/detection/RuleParser.hpp"

#include <algorithm>
#include <cctype>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace nids::detection {
namespace {

std::string trimCopy(std::string_view value) {
    std::size_t start = 0;
    while (start < value.size() && std::isspace(static_cast<unsigned char>(value[start])) != 0) {
        ++start;
    }

    std::size_t end = value.size();
    while (end > start && std::isspace(static_cast<unsigned char>(value[end - 1])) != 0) {
        --end;
    }

    return std::string(value.substr(start, end - start));
}

std::string toLowerCopy(std::string value) {
    std::transform(value.begin(),
                   value.end(),
                   value.begin(),
                   [](unsigned char character) { return static_cast<char>(std::tolower(character)); });
    return value;
}

bool startsWith(const std::string& value, const std::string& prefix) {
    return value.size() >= prefix.size() &&
           std::equal(prefix.begin(), prefix.end(), value.begin());
}

RuleAction parseAction(const std::string& token) {
    if (token == "alert") {
        return RuleAction::Alert;
    }

    throw std::invalid_argument("Unsupported rule action: " + token);
}

RuleProtocol parseProtocol(const std::string& token) {
    if (token == "any") {
        return RuleProtocol::Any;
    }
    if (token == "ip") {
        return RuleProtocol::IP;
    }
    if (token == "tcp") {
        return RuleProtocol::TCP;
    }
    if (token == "udp") {
        return RuleProtocol::UDP;
    }
    if (token == "icmp") {
        return RuleProtocol::ICMP;
    }

    throw std::invalid_argument("Unsupported rule protocol: " + token);
}

RuleDirection parseDirection(const std::string& token) {
    if (token == "->") {
        return RuleDirection::UniDirectional;
    }
    if (token == "<>") {
        return RuleDirection::BiDirectional;
    }

    throw std::invalid_argument("Unsupported rule direction: " + token);
}

AddressPattern parseAddressPattern(const std::string& token) {
    if (token == "any") {
        return {};
    }

    AddressPattern pattern{};
    pattern.any = false;
    pattern.ipv4Address = token;
    return pattern;
}

PortPattern parsePortPattern(const std::string& token) {
    if (token == "any") {
        return {};
    }

    const unsigned long parsed = std::stoul(token);
    if (parsed > 65535UL) {
        throw std::invalid_argument("Port out of range: " + token);
    }

    PortPattern pattern{};
    pattern.any = false;
    pattern.port = static_cast<std::uint16_t>(parsed);
    return pattern;
}

std::uint8_t parseByteValue(const std::string& value, const std::string& key) {
    const unsigned long parsed = std::stoul(value);
    if (parsed > 255UL) {
        throw std::invalid_argument("Option " + key + " must be between 0 and 255");
    }
    return static_cast<std::uint8_t>(parsed);
}

std::string requireQuotedString(const std::string& value, const std::string& key) {
    const std::string trimmed = trimCopy(value);
    if (trimmed.size() < 2U || trimmed.front() != '"' || trimmed.back() != '"') {
        throw std::invalid_argument("Option " + key + " must use quoted string syntax");
    }

    return trimmed.substr(1, trimmed.size() - 2U);
}

models::AlertSeverity parseSeverity(const std::string& token) {
    const std::string normalized = toLowerCopy(trimCopy(token));

    if (normalized == "info") {
        return models::AlertSeverity::Info;
    }
    if (normalized == "low") {
        return models::AlertSeverity::Low;
    }
    if (normalized == "medium") {
        return models::AlertSeverity::Medium;
    }
    if (normalized == "high") {
        return models::AlertSeverity::High;
    }
    if (normalized == "critical") {
        return models::AlertSeverity::Critical;
    }

    throw std::invalid_argument("Unsupported severity value: " + token);
}

std::vector<std::string> splitOptions(const std::string& block) {
    std::vector<std::string> options{};
    std::string current{};
    bool inQuotes = false;

    for (std::size_t index = 0; index < block.size(); ++index) {
        const char character = block[index];

        if (character == '"' && (index == 0U || block[index - 1] != '\\')) {
            inQuotes = !inQuotes;
            current.push_back(character);
            continue;
        }

        if (character == ';' && !inQuotes) {
            const std::string trimmed = trimCopy(current);
            if (!trimmed.empty()) {
                options.push_back(trimmed);
            }
            current.clear();
            continue;
        }

        current.push_back(character);
    }

    const std::string trimmed = trimCopy(current);
    if (!trimmed.empty()) {
        options.push_back(trimmed);
    }

    return options;
}

std::vector<std::uint8_t> parseHexSequence(const std::string& value) {
    std::vector<std::uint8_t> bytes{};
    std::istringstream stream(value);
    std::string token{};

    while (stream >> token) {
        if (token.size() != 2U) {
            throw std::invalid_argument("Hex content token must be two digits: " + token);
        }

        const unsigned long parsed = std::stoul(token, nullptr, 16);
        if (parsed > 0xFFUL) {
            throw std::invalid_argument("Hex content token out of range: " + token);
        }
        bytes.push_back(static_cast<std::uint8_t>(parsed));
    }

    return bytes;
}

ContentPattern parseContentPattern(const std::string& spec) {
    ContentPattern pattern{};
    bool hexMode = false;
    std::string hexBuffer{};

    for (const char character : spec) {
        if (character == '|') {
            if (hexMode) {
                const std::vector<std::uint8_t> hexBytes = parseHexSequence(hexBuffer);
                pattern.bytes.insert(pattern.bytes.end(), hexBytes.begin(), hexBytes.end());
                hexBuffer.clear();
                hexMode = false;
            } else {
                hexMode = true;
            }
            continue;
        }

        if (hexMode) {
            hexBuffer.push_back(character);
            continue;
        }

        pattern.bytes.push_back(static_cast<std::uint8_t>(character));
    }

    if (hexMode) {
        throw std::invalid_argument("Unterminated hex content block");
    }

    return pattern;
}

SignatureRule parseRuleLine(const std::string& line) {
    const std::size_t openParen = line.find('(');
    const std::size_t closeParen = line.rfind(')');

    if (openParen == std::string::npos || closeParen == std::string::npos || closeParen <= openParen) {
        throw std::invalid_argument("Rule must contain a parenthesized option block");
    }

    const std::string trailing = trimCopy(std::string_view(line).substr(closeParen + 1U));
    if (!trailing.empty() && !startsWith(trailing, "#")) {
        throw std::invalid_argument("Unexpected trailing characters after rule");
    }

    const std::string header = trimCopy(std::string_view(line).substr(0, openParen));
    const std::string optionBlock = std::string(std::string_view(line).substr(openParen + 1U, closeParen - openParen - 1U));

    std::istringstream headerStream(header);
    std::vector<std::string> headerTokens{};
    std::string token{};
    while (headerStream >> token) {
        headerTokens.push_back(token);
    }

    if (headerTokens.size() != 7U) {
        throw std::invalid_argument("Rule header must contain exactly 7 tokens before the option block");
    }

    SignatureRule rule{};
    rule.action = parseAction(toLowerCopy(headerTokens[0]));
    rule.protocol = parseProtocol(toLowerCopy(headerTokens[1]));
    rule.sourceAddress = parseAddressPattern(headerTokens[2]);
    rule.sourcePort = parsePortPattern(toLowerCopy(headerTokens[3]));
    rule.direction = parseDirection(headerTokens[4]);
    rule.destinationAddress = parseAddressPattern(headerTokens[5]);
    rule.destinationPort = parsePortPattern(toLowerCopy(headerTokens[6]));

    bool hasMessage = false;
    bool hasSid = false;

    const std::vector<std::string> options = splitOptions(optionBlock);
    for (const auto& option : options) {
        const std::size_t separator = option.find(':');
        if (separator == std::string::npos) {
            throw std::invalid_argument("Unsupported option syntax: " + option);
        }

        const std::string key = toLowerCopy(trimCopy(std::string_view(option).substr(0, separator)));
        const std::string value = trimCopy(std::string_view(option).substr(separator + 1U));

        if (key == "msg") {
            rule.message = requireQuotedString(value, key);
            hasMessage = true;
        } else if (key == "sid") {
            rule.sid = std::stoull(value);
            hasSid = true;
        } else if (key == "rev") {
            rule.rev = static_cast<std::uint32_t>(std::stoul(value));
        } else if (key == "severity") {
            rule.severity = parseSeverity(value);
        } else if (key == "itype") {
            rule.icmpType = parseByteValue(value, key);
        } else if (key == "icode") {
            rule.icmpCode = parseByteValue(value, key);
        } else if (key == "content") {
            rule.content = parseContentPattern(requireQuotedString(value, key));
        } else {
            throw std::invalid_argument("Unsupported rule option: " + key);
        }
    }

    if (!hasMessage) {
        throw std::invalid_argument("Rule is missing required msg option");
    }
    if (!hasSid) {
        throw std::invalid_argument("Rule is missing required sid option");
    }

    return rule;
}

}  // namespace

std::vector<SignatureRule> RuleParser::parseFile(const std::string& path) const {
    std::ifstream stream(path);
    if (!stream.is_open()) {
        throw std::runtime_error("Unable to open rule file: " + path);
    }

    std::ostringstream buffer;
    buffer << stream.rdbuf();
    return parseText(buffer.str());
}

std::vector<SignatureRule> RuleParser::parseText(std::string_view text) const {
    std::vector<SignatureRule> rules{};
    std::istringstream stream{std::string(text)};
    std::string line{};
    std::size_t lineNumber = 0;

    while (std::getline(stream, line)) {
        ++lineNumber;

        const std::string trimmed = trimCopy(line);
        if (trimmed.empty() || startsWith(trimmed, "#")) {
            continue;
        }

        try {
            rules.push_back(parseRuleLine(trimmed));
        } catch (const std::exception& exception) {
            throw std::runtime_error("Rule parse error on line " + std::to_string(lineNumber) +
                                     ": " + exception.what());
        }
    }

    return rules;
}

}  // namespace nids::detection
