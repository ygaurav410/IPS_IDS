#pragma once

#include "nids/pipeline/IPacketSink.hpp"

namespace nids::capture {

class ICaptureSource {
public:
    virtual ~ICaptureSource() = default;
    virtual void start(pipeline::IPacketSink& sink) = 0;
    virtual void stop() = 0;
};

}  // namespace nids::capture

