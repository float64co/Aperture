// (C) Float64 2016 MIT license
#pragma once
// The link, network and transport headers of one frame, as numbers.
//
// decode() builds text for every layer, which the UI wants and a one-line
// printer does not. This reads the same facts without allocating anything.
// tests/headers_test.cpp holds the two to the same answers.

#include <cstddef>
#include <cstdint>

namespace aperture {

struct Headers {
  // Problem says why parsing stopped early.
  enum Problem { None, ShortFrame, ShortIp4, BadIp4Length, ShortIp6, ShortExtension, ShortTcp, BadTcpLength, ShortUdp, ShortIcmp };
  Problem problem = None;
  unsigned etherType = 0;  // after any VLAN tags
  const std::uint8_t* arp = nullptr;      // a whole ARP body, or null
  const std::uint8_t* src = nullptr;      // IP addresses inside the frame: 4 or 16 bytes
  const std::uint8_t* dst = nullptr;
  bool v6 = false;
  int ipProto = -1;
  int ttl = -1;
  bool fragment = false;
  bool laterFragment = false;      // carries no transport header
  unsigned fragmentOffset = 0;     // in bytes
  bool hasPorts = false;
  unsigned sport = 0, dport = 0;
  unsigned tcpFlags = 0, window = 0;
  std::uint32_t seq = 0, ack = 0;
  int icmpType = -1, icmpCode = -1;
  std::size_t payloadOff = 0;  // end of the transport header
  std::size_t length = 0;      // transport payload according to the IP header, even if not captured
};

// parseHeaders reads at most len bytes. The result points into data.
Headers parseHeaders(const std::uint8_t* data, std::size_t len);

}  // namespace aperture
