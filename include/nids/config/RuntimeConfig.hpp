#pragma once

#include <cstddef>
#include <string>

namespace nids::config {

enum class BlockingMode {
    Manual,
    Automatic
};

struct CaptureConfig {
    std::string interfaceName{};
    std::string bpfFilter{};
    int snapshotLength{65535};
    int readTimeoutMs{1000};
    int bufferSizeBytes{4 * 1024 * 1024};
    bool promiscuousMode{true};
    int maxPackets{0};
};

struct LoggingConfig {
    std::string outputPath{"logs/nids-events.jsonl"};
    bool mirrorToStdout{true};
};

struct DetectionConfig {
    std::string rulesPath{"rules/local.rules"};
    bool signatureEngineEnabled{true};
    bool anomalyEngineEnabled{true};
    std::size_t portScanUniquePortThreshold{10};
    int portScanWindowMs{5000};
    std::size_t trafficSpikePacketThreshold{50};
    int trafficSpikeWindowMs{1000};
    int anomalyAlertCooldownMs{5000};
};

struct PreventionConfig {
    bool enabled{false};
    bool failSafeMode{true};
    BlockingMode blockingMode{BlockingMode::Manual};
};

struct RuntimeConfig {
    CaptureConfig capture{};
    LoggingConfig logging{};
    DetectionConfig detection{};
    PreventionConfig prevention{};
};

RuntimeConfig parseCommandLine(int argc, char** argv);
std::string buildUsage(const std::string& executableName);

}  // namespace nids::config
