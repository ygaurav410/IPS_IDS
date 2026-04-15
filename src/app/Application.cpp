#include "nids/app/Application.hpp"

#include <exception>
#include <string>
#include <utility>

namespace nids::app {

Application::Application(config::RuntimeConfig config)
    : config_(std::move(config)),
      logger_(config_.logging),
      parser_(),
      detectionEngine_(),
      decisionEngine_(),
      preventionController_(),
      pipeline_(parser_, detectionEngine_, decisionEngine_, preventionController_, logger_, config_),
      captureSource_(config_.capture) {}

int Application::run() {
    logger_.logSystemEvent(logging::LogSeverity::Info,
                           "application",
                           "Starting NIDS sensor on interface " + config_.capture.interfaceName);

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

