#pragma once
#include "capture/capture_source.hpp"

namespace photon {

// Windows capture through Npcap (https://npcap.com). wpcap.dll is loaded at runtime, so building
// needs no Npcap SDK and the program still starts (with a clear message) if Npcap isn't installed.
//
// NOTE: written against the documented libpcap API but NOT yet compiled or run on Windows.
class NpcapSource final : public CaptureSource {
 public:
  ~NpcapSource() override { close(); }
  bool open(const std::string& iface, std::string& err) override;
  bool next(RawPacket& out, int timeoutMs) override;
  void close() override;
  bool setKernelFilter(const std::vector<BpfInsn>& prog, std::string& err) override;
  std::uint64_t drops() const override;
  std::string describe() const override { return desc_; }

 private:
  void* pcap_ = nullptr;
  std::string desc_;
};

}  // namespace photon
