#pragma once
#include <cstdint>

namespace aperture {

// Binary compatible with struct sock_filter (Linux) and struct bpf_insn (libpcap/Npcap).
struct BpfInsn {
  std::uint16_t code;
  std::uint8_t jt, jf;
  std::uint32_t k;
};

}  // namespace aperture
