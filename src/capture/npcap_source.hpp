// (C) Float64 2016 MIT license
#pragma once
// The Windows live-capture backend.

#include "capture/capture_source.hpp"

namespace aperture {

// Windows capture through Npcap (https://npcap.com). wpcap.dll is loaded at runtime, so building
// needs no Npcap SDK and the program still starts (with a clear message) if Npcap isn't installed.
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
  unsigned link_ = 1;
  std::string desc_;
};

}  // namespace aperture
