#pragma once

#include "nids/models/Packet.hpp"

namespace nids::parsing {

class IPacketParser {
public:
    virtual ~IPacketParser() = default;
    virtual models::ParsedPacket parse(const models::RawPacket& packet) const = 0;
};

class PacketParser final : public IPacketParser {
public:
    models::ParsedPacket parse(const models::RawPacket& packet) const override;
};

}  // namespace nids::parsing

