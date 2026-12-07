// (C) Float64 2016 MIT license
#pragma once
// The macOS live-capture backend, using the /dev/bpf devices.

#include <cstdint>
#include <vector>

#include "capture/capture_source.hpp"

namespace aperture {

// BpfSource captures from one interface through a BPF device. Opening a device
// needs root (or read access to /dev/bpf*). The kernel hands over a buffer
// holding many packets, which next() returns one at a time.
class BpfSource final : public CaptureSource {
 public:
  ~BpfSource() override { close(); }
  bool open(const std::string& iface, std::string& err) override;
  bool next(RawPacket& out, int timeoutMs) override;
  void close() override;
  bool setKernelFilter(const std::vector<BpfInsn>& prog, std::string& err) override;
  std::uint64_t drops() const override;
  std::string describe() const override { return desc_; }
  void setBufferMegabytes(unsigned mb) override { megabytes_ = mb < 1 ? 1 : mb > 64 ? 64 : mb; }

 private:
  int fd_ = -1;
  unsigned link_ = 1, megabytes_ = 4;
  std::vector<std::uint8_t> buf_;
  std::size_t pos_ = 0, have_ = 0;  // unread part of buf_
  std::string desc_;
};

}  // namespace aperture
