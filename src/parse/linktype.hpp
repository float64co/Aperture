// (C) Float64 2016 MIT license
#pragma once
// Link types other than Ethernet.
//
// Everything past capture assumes an Ethernet frame. Rather than teach each part
// about other link layers, their packets are given a stand-in Ethernet header as
// they come in. Saved files therefore contain Ethernet frames.

#include <cstdint>
#include <vector>

namespace aperture {

// linkSupported reports whether a pcap link type can be read: Ethernet, BSD
// loopback, raw IP, and Linux "cooked" captures (SLL and SLL2).
inline bool linkSupported(unsigned link) {
  switch (link) {
    case 0: case 1: case 12: case 14: case 101: case 108: case 113: case 228: case 229: case 276: return true;
    default: return false;
  }
}

// toEthernet rewrites a packet of the given link type in place, adjusting
// wireLen to match. It returns false if the packet is too short or is not
// something that can be expressed as an Ethernet frame.
inline bool toEthernet(unsigned link, std::vector<std::uint8_t>& data, std::uint32_t& wireLen) {
  if (link == 1) return true;
  if (!linkSupported(link)) return false;
  std::uint8_t eth[14] = {0};  // destination, source, EtherType
  std::size_t strip = 0;
  if (link == 113 || link == 276) {  // SLL: 16 bytes; SLL2: 20 bytes
    strip = link == 113 ? 16 : 20;
    if (data.size() < strip) return false;
    const std::size_t proto = link == 113 ? 14 : 0, addrLen = link == 113 ? 5 : 11, addr = link == 113 ? 6 : 12;
    if (data[addrLen] == 6)
      for (int i = 0; i < 6; ++i) eth[6 + i] = data[addr + static_cast<std::size_t>(i)];
    eth[12] = data[proto];
    eth[13] = data[proto + 1];
  } else {  // raw IP, or loopback's four-byte address family followed by IP
    strip = (link == 0 || link == 108) ? 4 : 0;
    if (data.size() <= strip) return false;
    const unsigned version = data[strip] >> 4;
    if (version != 4 && version != 6) return false;
    eth[12] = version == 4 ? 0x08 : 0x86;
    eth[13] = version == 4 ? 0x00 : 0xdd;
  }
  data.erase(data.begin(), data.begin() + static_cast<std::ptrdiff_t>(strip));
  data.insert(data.begin(), eth, eth + 14);
  wireLen = (wireLen > strip ? wireLen - static_cast<std::uint32_t>(strip) : 0) + 14;
  return true;
}

}  // namespace aperture
