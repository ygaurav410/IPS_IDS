#include "nids/app/Application.hpp"

#include <exception>
#include <memory>
#include <string>
#include <utility>

#include "nids/detection/AnomalyDetectionEngine.hpp"
#include "nids/detection/SignatureDetectionEngine.hpp"

namespace nids::app {

Application::Application(config::RuntimeConfig config)
    : config_(std::move(config)),
      logger_(config_.logging),
      parser_(),
      detectionEngine_(),
      loadedSignatureRules_(0),
      decisionEngine_(),
      preventionController_(),
      pipeline_(parser_, detectionEngine_, decisionEngine_, preventionController_, logger_, config_),
      captureSource_(config_.capture) {
    if (config_.detection.signatureEngineEnabled) {
        auto signatureEngine = detection::SignatureDetectionEngine::fromRuleFile(config_.detection.rulesPath);
        loadedSignatureRules_ = signatureEngine.ruleCount();
        detectionEngine_.addEngine(
            std::make_unique<detection::SignatureDetectionEngine>(std::move(signatureEngine)));
    }

    if (config_.detection.anomalyEngineEnabled) {
        detectionEngine_.addEngine(
            std::make_unique<detection::AnomalyDetectionEngine>(config_.detection));
    }
}

int Application::run() {
    logger_.logSystemEvent(logging::LogSeverity::Info,
                           "application",
                           "Starting NIDS sensor on interface " + config_.capture.interfaceName);

    if (config_.detection.signatureEngineEnabled) {
        logger_.logSystemEvent(logging::LogSeverity::Info,
                               "detection",
                               "Loaded " + std::to_string(loadedSignatureRules_) +
                                   " signature rules from " + config_.detection.rulesPath);
    } else {
        logger_.logSystemEvent(logging::LogSeverity::Warning,
                               "detection",
                               "Signature detection disabled by configuration");
    }

    if (config_.detection.anomalyEngineEnabled) {
        logger_.logSystemEvent(logging::LogSeverity::Info,
                               "detection",
                               "Anomaly detection enabled: port-scan threshold=" +
                                   std::to_string(config_.detection.portScanUniquePortThreshold) +
                                   ", traffic-spike threshold=" +
                                   std::to_string(config_.detection.trafficSpikePacketThreshold));
    } else {
        logger_.logSystemEvent(logging::LogSeverity::Warning,
                               "detection",
                               "Anomaly detection disabled by configuration");
    }

    if (config_.prevention.enabled) {
        logger_.logSystemEvent(logging::LogSeverity::Warning,
                               "prevention",
                               "Prevention path enabled, but Phase 1 controller is a no-op for safety");
    }

    try {
        captureSource_.start(pipeline_);
    } catch (const std::exception& exception) {
        logger_.logSystemEvent(logging::LogSeverity::Error,
                               "application",
                               "Capture terminated with error: " + std::string(exception.what()));
        throw;
    }

    logger_.logSystemEvent(logging::LogSeverity::Info,
                           "application",
                           "Capture completed. processed_packets=" +
                               std::to_string(pipeline_.processedPackets()));
    return 0;
}

}  // namespace nids::app
