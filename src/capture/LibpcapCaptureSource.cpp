#include "nids/capture/LibpcapCaptureSource.hpp"

#include <chrono>
#include <stdexcept>
#include <string>
#include <utility>

namespace nids::capture {
namespace {

std::chrono::system_clock::time_point toTimePoint(const timeval& value) {
    return std::chrono::system_clock::time_point{
        std::chrono::seconds(value.tv_sec) + std::chrono::microseconds(value.tv_usec)};
}

}  // namespace

LibpcapCaptureSource::LibpcapCaptureSource(config::CaptureConfig config)
    : config_(std::move(config)) {}

LibpcapCaptureSource::~LibpcapCaptureSource() {
    stop();
    if (handle_ != nullptr) {
        pcap_close(handle_);
        handle_ = nullptr;
    }
}

void LibpcapCaptureSource::start(pipeline::IPacketSink& sink) {
    if (running_.load()) {
        throw std::runtime_error("Capture source is already running");
    }

    openHandle();
    applyFilter();

    CallbackContext context{this, &sink};
    running_.store(true);

    const int packetLimit = config_.maxPackets > 0 ? config_.maxPackets : 0;
    const int result =
        pcap_loop(handle_, packetLimit, &LibpcapCaptureSource::dispatch, reinterpret_cast<u_char*>(&context));

    running_.store(false);

    if (result == PCAP_ERROR_BREAK) {
        return;
    }

    if (result < 0) {
        throw std::runtime_error("pcap_loop failed: " + std::string(pcap_geterr(handle_)));
    }
}

void LibpcapCaptureSource::stop() {
    if (handle_ != nullptr && running_.exchange(false)) {
        pcap_breakloop(handle_);
    }
}

void LibpcapCaptureSource::dispatch(u_char* userData, const pcap_pkthdr* header, const u_char* packetBytes) {
    auto* context = reinterpret_cast<CallbackContext*>(userData);
    if (context == nullptr || context->self == nullptr || context->sink == nullptr ||
        header == nullptr || packetBytes == nullptr) {
        return;
    }

    context->sink->consume(context->self->makePacket(*header, packetBytes));
}

void LibpcapCaptureSource::openHandle() {
    if (handle_ != nullptr) {
        return;
    }

    if (config_.interfaceName.empty()) {
        throw std::invalid_argument("Interface name must be provided before starting capture");
    }

    char errbuf[PCAP_ERRBUF_SIZE]{};
    handle_ = pcap_create(config_.interfaceName.c_str(), errbuf);

    if (handle_ == nullptr) {
        throw std::runtime_error("pcap_create failed: " + std::string(errbuf));
    }

    const auto fail = [this](const std::string& message) {
        pcap_close(handle_);
        handle_ = nullptr;
        throw std::runtime_error(message);
    };

    if (pcap_set_snaplen(handle_, config_.snapshotLength) != 0) {
        fail("pcap_set_snaplen failed: " + std::string(pcap_geterr(handle_)));
    }

    if (pcap_set_promisc(handle_, config_.promiscuousMode ? 1 : 0) != 0) {
        fail("pcap_set_promisc failed: " + std::string(pcap_geterr(handle_)));
    }

    if (pcap_set_timeout(handle_, config_.readTimeoutMs) != 0) {
        fail("pcap_set_timeout failed: " + std::string(pcap_geterr(handle_)));
    }

    if (pcap_set_buffer_size(handle_, config_.bufferSizeBytes) != 0) {
        fail("pcap_set_buffer_size failed: " + std::string(pcap_geterr(handle_)));
    }

    const int activateResult = pcap_activate(handle_);
    if (activateResult < 0) {
        fail("pcap_activate failed: " + std::string(pcap_geterr(handle_)));
    }

    dataLinkType_ = pcap_datalink(handle_);
}

void LibpcapCaptureSource::applyFilter() {
    if (config_.bpfFilter.empty()) {
        return;
    }

    bpf_program compiledFilter{};
    if (pcap_compile(handle_, &compiledFilter, config_.bpfFilter.c_str(), 1, PCAP_NETMASK_UNKNOWN) < 0) {
        throw std::runtime_error("pcap_compile failed: " + std::string(pcap_geterr(handle_)));
    }

    const int setFilterResult = pcap_setfilter(handle_, &compiledFilter);
    pcap_freecode(&compiledFilter);

    if (setFilterResult < 0) {
        throw std::runtime_error("pcap_setfilter failed: " + std::string(pcap_geterr(handle_)));
    }
}

models::RawPacket LibpcapCaptureSource::makePacket(const pcap_pkthdr& header, const u_char* packetBytes) const {
    models::RawPacket packet{};
    packet.metadata.timestamp = toTimePoint(header.ts);
    packet.metadata.interfaceName = config_.interfaceName;
    packet.metadata.capturedLength = header.caplen;
    packet.metadata.originalLength = header.len;
    packet.metadata.dataLinkType = dataLinkType_;
    packet.bytes.assign(packetBytes, packetBytes + header.caplen);
    return packet;
}

}  // namespace nids::capture
