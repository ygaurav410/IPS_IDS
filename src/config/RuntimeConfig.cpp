#include "nids/config/RuntimeConfig.hpp"

#include <sstream>
#include <stdexcept>
#include <string>

namespace nids::config {
namespace {

std::string requireValue(int argc, char** argv, int& index, const std::string& flag) {
    if (index + 1 >= argc) {
        throw std::invalid_argument("Missing value for " + flag);
    }

    ++index;
    return argv[index];
}

int parseNonNegativeInteger(const std::string& value, const std::string& flag) {
    const int parsed = std::stoi(value);
    if (parsed < 0) {
        throw std::invalid_argument(flag + " must be non-negative");
    }
    return parsed;
}

BlockingMode parseBlockingMode(const std::string& value) {
    if (value == "manual") {
        return BlockingMode::Manual;
    }
    if (value == "auto") {
        return BlockingMode::Automatic;
    }

    throw std::invalid_argument("Unsupported block mode: " + value + ". Expected manual or auto.");
}

}  // namespace

RuntimeConfig parseCommandLine(int argc, char** argv) {
    RuntimeConfig config{};

    for (int index = 1; index < argc; ++index) {
        const std::string argument = argv[index];

        if (argument == "--interface" || argument == "-i") {
            config.capture.interfaceName = requireValue(argc, argv, index, argument);
        } else if (argument == "--filter" || argument == "-f") {
            config.capture.bpfFilter = requireValue(argc, argv, index, argument);
        } else if (argument == "--output" || argument == "-o") {
            config.logging.outputPath = requireValue(argc, argv, index, argument);
        } else if (argument == "--rules") {
            config.detection.rulesPath = requireValue(argc, argv, index, argument);
        } else if (argument == "--count" || argument == "-c") {
            config.capture.maxPackets = parseNonNegativeInteger(requireValue(argc, argv, index, argument), argument);
        } else if (argument == "--timeout-ms") {
            config.capture.readTimeoutMs = parseNonNegativeInteger(requireValue(argc, argv, index, argument), argument);
        } else if (argument == "--snaplen") {
            config.capture.snapshotLength = parseNonNegativeInteger(requireValue(argc, argv, index, argument), argument);
        } else if (argument == "--buffer-size") {
            config.capture.bufferSizeBytes = parseNonNegativeInteger(requireValue(argc, argv, index, argument), argument);
        } else if (argument == "--no-promisc") {
            config.capture.promiscuousMode = false;
        } else if (argument == "--quiet") {
            config.logging.mirrorToStdout = false;
        } else if (argument == "--no-signatures") {
            config.detection.signatureEngineEnabled = false;
        } else if (argument == "--no-anomalies") {
            config.detection.anomalyEngineEnabled = false;
        } else if (argument == "--port-scan-threshold") {
            config.detection.portScanUniquePortThreshold = static_cast<std::size_t>(
                parseNonNegativeInteger(requireValue(argc, argv, index, argument), argument));
        } else if (argument == "--port-scan-window-ms") {
            config.detection.portScanWindowMs =
                parseNonNegativeInteger(requireValue(argc, argv, index, argument), argument);
        } else if (argument == "--traffic-spike-threshold") {
            config.detection.trafficSpikePacketThreshold = static_cast<std::size_t>(
                parseNonNegativeInteger(requireValue(argc, argv, index, argument), argument));
        } else if (argument == "--traffic-spike-window-ms") {
            config.detection.trafficSpikeWindowMs =
                parseNonNegativeInteger(requireValue(argc, argv, index, argument), argument);
        } else if (argument == "--anomaly-cooldown-ms") {
            config.detection.anomalyAlertCooldownMs =
                parseNonNegativeInteger(requireValue(argc, argv, index, argument), argument);
        } else if (argument == "--enable-prevention") {
            config.prevention.enabled = true;
        } else if (argument == "--disable-failsafe") {
            config.prevention.failSafeMode = false;
        } else if (argument == "--block-mode") {
            config.prevention.blockingMode = parseBlockingMode(requireValue(argc, argv, index, argument));
        } else if (argument == "--help" || argument == "-h") {
            continue;
        } else {
            throw std::invalid_argument("Unknown argument: " + argument);
        }
    }

    if (config.capture.interfaceName.empty()) {
        throw std::invalid_argument("Capture interface is required. Use --interface <name>.");
    }

    return config;
}

std::string buildUsage(const std::string& executableName) {
    std::ostringstream usage;
    usage
        << "Usage: " << executableName << " --interface <name> [options]\n\n"
        << "Options:\n"
        << "  -i, --interface <name>    Capture interface, required\n"
        << "  -f, --filter <expr>       BPF capture filter\n"
        << "  -o, --output <path>       JSONL output path\n"
        << "      --rules <path>        Signature rule file path\n"
        << "  -c, --count <n>           Stop after N packets\n"
        << "      --timeout-ms <ms>     libpcap read timeout\n"
        << "      --snaplen <bytes>     Snapshot length\n"
        << "      --buffer-size <bytes> Capture buffer size\n"
        << "      --no-promisc          Disable promiscuous mode\n"
        << "      --quiet               Disable stdout log mirroring\n"
        << "      --no-signatures       Disable signature detection\n"
        << "      --no-anomalies        Disable anomaly detection\n"
        << "      --port-scan-threshold <n>    Unique TCP ports in window before alert\n"
        << "      --port-scan-window-ms <ms>   Port-scan detection window\n"
        << "      --traffic-spike-threshold <n> Packets in window before alert\n"
        << "      --traffic-spike-window-ms <ms> Traffic-spike detection window\n"
        << "      --anomaly-cooldown-ms <ms>   Cooldown before repeating anomaly alert\n"
        << "      --enable-prevention   Enable prevention policy path\n"
        << "      --block-mode <mode>   manual | auto\n"
        << "      --disable-failsafe    Allow automatic block decisions\n"
        << "  -h, --help                Show this help\n";

    return usage.str();
}

}  // namespace nids::config
