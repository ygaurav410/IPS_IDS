#pragma once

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

struct PreventionConfig {
    bool enabled{false};
    bool failSafeMode{true};
    BlockingMode blockingMode{BlockingMode::Manual};
};

struct RuntimeConfig {
    CaptureConfig capture{};
    LoggingConfig logging{};
    PreventionConfig prevention{};
};

RuntimeConfig parseCommandLine(int argc, char** argv);
std::string buildUsage(const std::string& executableName);

}  // namespace nids::config

