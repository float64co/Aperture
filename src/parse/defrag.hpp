// (C) Float64 2016 MIT license
#pragma once
// IP fragment reassembly, for IPv4 and IPv6.

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace aperture {

// Defragmenter collects the fragments of datagrams and rebuilds them.
//
// Fragments are attacker-controlled, so everything is bounded: the number of
// datagrams in progress, the pieces in each, their size, and how long an
// incomplete one is kept. Where fragments overlap, the bytes seen first win.
class Defragmenter {
 public:
  // add considers one Ethernet frame captured at time `seconds`. When it is the
  // fragment that completes a datagram, add returns the number of fragments and
  // sets `whole` to an equivalent unfragmented frame. Otherwise it returns 0.
  std::size_t add(const std::uint8_t* frame, std::size_t len, double seconds, std::vector<std::uint8_t>& whole);
  std::size_t pending() const { return parts_.size(); }

 private:
  static constexpr std::size_t kMaxDatagrams = 256, kMaxPieces = 128, kMaxPayload = 65535;
  static constexpr double kTimeout = 30.0;

  struct Datagram {
    std::vector<std::uint8_t> head;                        // everything before the fragmented data, from offset 0
    std::map<std::size_t, std::vector<std::uint8_t>> data;  // by offset
    std::size_t total = 0;                                  // known once the last fragment arrives
    std::size_t pieces = 0;
    std::size_t ipAt = 0, nextAt = 0;                       // positions in head
    std::uint8_t next = 0;                                  // IPv6: the header that follows the fragment header
    double first = 0;
  };
  std::map<std::string, Datagram> parts_;
};

}  // namespace aperture
