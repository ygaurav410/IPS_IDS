#pragma once

#include "nids/models/Packet.hpp"

namespace nids::pipeline {

class IPacketSink {
public:
    virtual ~IPacketSink() = default;
    virtual void consume(models::RawPacket packet) = 0;
};

}  // namespace nids::pipeline

