// (C) Float64 2016 MIT license
#pragma once
// The boundary between Aperture and the operating system's capture facility.
//
// Everything above this interface is portable.

#include <chrono>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "bpf/bpf_insn.hpp"

namespace aperture {

// RawPacket is a frame as it came off the wire or out of a file.
struct RawPacket {
  std::chrono::system_clock::time_point ts;
  std::vector<std::uint8_t> data;  // captured bytes, starting at the Ethernet header
  std::uint32_t wireLen = 0;       // original length on the wire
  std::string comment;             // user annotation (stored in pcapng files)
  std::vector<std::uint8_t> whole;  // if this fragment completed a datagram: the rebuilt frame
  bool unfiltered = false;          // the kernel filter was not applied to this one

  // bytes is what was decoded, and what PacketInfo's offsets refer to. Files are
  // always written from data, which is what was really captured.
  const std::vector<std::uint8_t>& bytes() const { return whole.empty() ? data : whole; }
};

// InterfaceInfo describes an interface for the picker.
struct InterfaceInfo {
  std::string name;
  std::string description;
  bool up = false;
  std::uint64_t rxPackets = ~0ull;  // ~0 = unknown
};

// One implementation per platform (plus a pcap file replay source). Pull model: the caller owns the thread.
class CaptureSource {
 public:
  virtual ~CaptureSource() = default;
  // iface may be empty = all interfaces (where the backend supports it).
  virtual bool open(const std::string& iface, std::string& err) = 0;
  // Waits up to timeoutMs. Returns true if a packet was stored in `out`.
  virtual bool next(RawPacket& out, int timeoutMs) = 0;
  virtual void close() = 0;

  // Optional features. Defaults: unsupported.
  virtual bool setKernelFilter(const std::vector<BpfInsn>&, std::string& err) { err = "kernel filters are not supported by this backend"; return false; }
  virtual std::uint64_t drops() const { return 0; }  // packets the kernel dropped because we were too slow
  virtual bool finished() const { return false; }    // true once a file replay hits EOF
  virtual void setBufferMegabytes(unsigned) {}       // kernel capture buffer size; call before open()
  virtual std::string describe() const { return ""; }
  virtual void setPromiscuous(bool) {}  // see traffic for other hosts; call before open()
  virtual void updateStats() {}         // bring drops() up to date now
  virtual void interrupt() {}           // make a blocked next() return; safe from another thread
};

// Returns nullptr if no live backend exists for this platform.
std::unique_ptr<CaptureSource> makeCaptureSource();
// Interfaces a live capture could use (may be empty if the platform can't enumerate).
std::vector<InterfaceInfo> listInterfaces();

}  // namespace aperture
