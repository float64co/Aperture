#include "capture/capture_source.hpp"

#if defined(__linux__)
#include "capture/af_packet_source.hpp"
#elif defined(_WIN32)
#include "capture/npcap_source.hpp"
#endif

namespace aperture {

std::unique_ptr<CaptureSource> makeCaptureSource() {
#if defined(__linux__)
  return std::make_unique<AfPacketSource>();
#elif defined(_WIN32)
  return std::make_unique<NpcapSource>();
#else
  return nullptr;  // TODO: macOS (BPF devices / libpcap)
#endif
}

#if !defined(__linux__) && !defined(_WIN32)
std::vector<InterfaceInfo> listInterfaces() { return {}; }
#endif

}  // namespace aperture
