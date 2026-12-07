// (C) Float64 2016 MIT license

// Choosing the capture backend at compile time.

#include "capture/capture_source.hpp"

#if defined(__linux__)
#include "capture/af_packet_source.hpp"
#elif defined(_WIN32)
#include "capture/npcap_source.hpp"
#elif defined(__APPLE__)
#include "capture/bpf_source.hpp"
#endif

namespace aperture {

// makeCaptureSource returns the live backend for this platform.
std::unique_ptr<CaptureSource> makeCaptureSource() {
#if defined(__linux__)
  return std::make_unique<AfPacketSource>();
#elif defined(_WIN32)
  return std::make_unique<NpcapSource>();
#elif defined(__APPLE__)
  return std::make_unique<BpfSource>();
#else
  return nullptr;
#endif
}

#if !defined(__linux__) && !defined(_WIN32) && !defined(__APPLE__)
std::vector<InterfaceInfo> listInterfaces() { return {}; }
#endif

}  // namespace aperture
