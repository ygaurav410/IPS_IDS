#pragma once

#include <atomic>

#if __has_include(<pcap/pcap.h>)
#include <pcap/pcap.h>
#elif __has_include(<pcap.h>)
#include <pcap.h>
#else
#error "libpcap headers were not found"
#endif

#include "nids/capture/ICaptureSource.hpp"
#include "nids/config/RuntimeConfig.hpp"
#include "nids/models/Packet.hpp"

namespace nids::capture {

class LibpcapCaptureSource final : public ICaptureSource {
public:
    explicit LibpcapCaptureSource(config::CaptureConfig config);
    ~LibpcapCaptureSource() override;

    void start(pipeline::IPacketSink& sink) override;
    void stop() override;

private:
    struct CallbackContext {
        LibpcapCaptureSource* self;
        pipeline::IPacketSink* sink;
    };

    static void dispatch(u_char* userData, const pcap_pkthdr* header, const u_char* packetBytes);

    void openHandle();
    void applyFilter();
    models::RawPacket makePacket(const pcap_pkthdr& header, const u_char* packetBytes) const;

    config::CaptureConfig config_{};
    pcap_t* handle_{nullptr};
    std::atomic_bool running_{false};
    int dataLinkType_{0};
};

}  // namespace nids::capture
