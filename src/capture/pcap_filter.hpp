// (C) Float64 2016 MIT license
#pragma once
// tcpdump filter syntax, compiled by libpcap itself.
//
// Using the library rather than imitating it means an expression selects exactly
// the packets tcpdump would. On Windows the compiler is taken from Npcap's
// wpcap.dll at run time. A build without libpcap reports that it cannot compile.

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "bpf/bpf_insn.hpp"

namespace aperture {

class PcapFilter {
 public:
  // compile translates expr for Ethernet frames. Matching packets are truncated
  // to snaplen when the program runs in the kernel.
  bool compile(const std::string& expr, unsigned snaplen, std::string& err);

  // load adopts an already compiled program, so that libpcap's interpreter can
  // run it. Returns false if this build has no libpcap.
  bool load(const std::vector<BpfInsn>& prog);

  // insns is the program, ready to attach to a capture source.
  const std::vector<BpfInsn>& insns() const { return insns_; }

  // matches runs the program over a frame in userspace.
  bool matches(const std::uint8_t* data, std::size_t len, std::size_t wireLen) const;

 private:
  std::vector<BpfInsn> insns_;
};

}  // namespace aperture
