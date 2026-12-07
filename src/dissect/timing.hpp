// (C) Float64 2016 MIT license
#pragma once
// How long answers took.
//
// Requests are remembered until their reply is seen, and the reply gets a field
// with the delay in whole milliseconds: dns.time, tcp.rtt (SYN to SYN/ACK) and
// http.time (request to status line). Memory is bounded.

#include <deque>
#include <string>

#include "core/capped.hpp"
#include "parse/decode.hpp"

namespace aperture {
namespace dissect {

class Timing {
 public:
  // add looks at one packet captured at the given time.
  void add(double seconds, PacketInfo& p);

 private:
  Capped<std::string, double, 4096> dns_, syn_;
  Capped<std::string, std::deque<double>, 4096> http_;  // requests may be pipelined
};

}  // namespace dissect
}  // namespace aperture
