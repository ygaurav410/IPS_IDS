#pragma once

#include <cstddef>
#include <memory>

#include "nids/capture/LibpcapCaptureSource.hpp"
#include "nids/config/RuntimeConfig.hpp"
#include "nids/decision/SimpleDecisionEngine.hpp"
#include "nids/detection/CompositeDetectionEngine.hpp"
#include "nids/logging/JsonLineLogger.hpp"
#include "nids/parsing/PacketParser.hpp"
#include "nids/pipeline/PacketPipeline.hpp"
#include "nids/prevention/NoopPreventionController.hpp"

namespace nids::app {

class Application {
public:
    explicit Application(config::RuntimeConfig config);
    int run();

private:
    config::RuntimeConfig config_{};
    logging::JsonLineLogger logger_;
    parsing::PacketParser parser_{};
    detection::CompositeDetectionEngine detectionEngine_{};
    std::size_t loadedSignatureRules_{0};
    decision::SimpleDecisionEngine decisionEngine_{};
    prevention::NoopPreventionController preventionController_{};
    pipeline::PacketPipeline pipeline_;
    capture::LibpcapCaptureSource captureSource_;
};

}  // namespace nids::app
