// (C) Float64 2016 MIT license
#pragma once
// The Linux live-capture backend.

#include <atomic>
#include <chrono>

#include "capture/capture_source.hpp"

struct tpacket_block_desc;
struct tpacket3_hdr;

namespace aperture {

// Linux raw AF_PACKET socket. Needs root or CAP_NET_RAW.
// Uses a memory-mapped TPACKET_V3 ring (kernel timestamps, batching, no per-packet syscalls)
// and quietly falls back to plain recvmsg() if the ring can't be set up.
class AfPacketSource final : public CaptureSource {
 public:
  ~AfPacketSource() override { close(); }
  bool open(const std::string& iface, std::string& err) override;
  bool next(RawPacket& out, int timeoutMs) override;
  void close() override;
  bool setKernelFilter(const std::vector<BpfInsn>& prog, std::string& err) override;
  std::uint64_t drops() const override { return drops_; }
  void updateStats() override;
  void setPromiscuous(bool on) override { promiscuous_ = on; }
  std::string describe() const override { return desc_; }
  void setBufferMegabytes(unsigned mb) override { ringMb_ = mb < 1 ? 1 : mb > 1024 ? 1024 : mb; }

 private:
  bool setupRing();
  bool nextRing(RawPacket& out, int timeoutMs);
  bool nextPlain(RawPacket& out, int timeoutMs);
  void releaseBlock();
  void pollStats();

  int fd_ = -1;
  int loIndex_ = 0;
  unsigned ringMb_ = 64;
  bool promiscuous_ = false;
  std::string desc_;
  std::atomic<std::uint64_t> drops_{0};
  std::chrono::steady_clock::time_point lastStats_{};

  // TPACKET_V3 ring state
  char* ring_ = nullptr;
  std::size_t ringBytes_ = 0, blockSize_ = 0;
  unsigned blockCount_ = 0, curBlock_ = 0, left_ = 0;
  tpacket_block_desc* blk_ = nullptr;
  tpacket3_hdr* pkt_ = nullptr;
  bool ringV3_ = false;

  std::vector<std::uint8_t> buf_ = std::vector<std::uint8_t>(65536);
};

}  // namespace aperture
