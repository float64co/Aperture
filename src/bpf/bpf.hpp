// (C) Float64 2016 MIT license
#pragma once
// Compiles (the kernel-friendly subset of) a Filter into classic BPF, for
// SO_ATTACH_FILTER on Linux or pcap_setfilter on Windows/macOS.
#include <cstdint>
#include <string>
#include <vector>

#include "bpf/bpf_insn.hpp"
#include "filter/filter.hpp"

namespace aperture {

// BpfProgram is the result of compiling a filter for the kernel.
struct BpfProgram {
  std::vector<BpfInsn> insns;  // empty = accept everything
  bool exact = true;           // false: some terms can't run in the kernel and are only applied later
  int pushed = 0, total = 0;   // how many leaf terms went into the kernel program
};

// Over-approximates the filter (the kernel never drops a packet the filter would keep).
// Frames are assumed to start at the Ethernet header. VLAN-tagged frames, IP fragments and IPv6 packets with extension
// headers are passed through for userspace to judge.
bool compileBpf(const Filter& f, BpfProgram& out, std::string& err);

}  // namespace aperture
