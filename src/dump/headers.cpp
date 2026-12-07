// (C) Float64 2016 MIT license

// The allocation-free header parser. The input is untrusted, so every read is
// preceded by a length check. It mirrors parse/decode.cpp.

#include "dump/headers.hpp"

#include "parse/format.hpp"

namespace aperture {
namespace {

using fmt::be16;
using fmt::be32;

// transport reads the L4 header at d, with n bytes available.
void transport(unsigned proto, const std::uint8_t* d, std::size_t n, std::size_t off, Headers& h) {
  h.ipProto = static_cast<int>(proto);
  if (proto == 6) {
    if (n < 20) { h.problem = Headers::ShortTcp; return; }
    const std::size_t size = static_cast<std::size_t>(d[12] >> 4) * 4;
    if (size < 20 || size > n) { h.problem = Headers::BadTcpLength; return; }
    h.hasPorts = true;
    h.sport = be16(d);
    h.dport = be16(d + 2);
    h.seq = be32(d + 4);
    h.ack = be32(d + 8);
    h.tcpFlags = d[13];
    h.window = be16(d + 14);
    h.payloadOff = off + size;
  } else if (proto == 17) {
    if (n < 8) { h.problem = Headers::ShortUdp; return; }
    h.hasPorts = true;
    h.sport = be16(d);
    h.dport = be16(d + 2);
    h.payloadOff = off + 8;
  } else if (proto == 1 || proto == 58) {
    if (n < 2) { h.problem = Headers::ShortIcmp; return; }
    h.icmpType = d[0];
    h.icmpCode = d[1];
    h.payloadOff = off + (n < 8 ? n : 8);
  } else {
    h.payloadOff = off;
  }
}

// ipv4 and ipv6 return where the datagram ends, as an offset in the frame.
std::size_t ipv4(const std::uint8_t* d, std::size_t n, std::size_t off, Headers& h) {
  if (n < 20) { h.problem = Headers::ShortIp4; return 0; }
  const std::size_t ihl = (d[0] & 0x0f) * 4u;
  if (ihl < 20 || ihl > n) { h.problem = Headers::BadIp4Length; return 0; }
  const std::size_t total = be16(d + 2);
  if (total >= ihl && total < n) n = total;  // strip Ethernet padding
  h.src = d + 12;
  h.dst = d + 16;
  h.ttl = d[8];
  const unsigned field = be16(d + 6);
  h.fragment = field & 0x3fff;
  if (field & 0x1fff) {
    h.ipProto = d[9];
    h.laterFragment = true;
    h.fragmentOffset = (field & 0x1fff) * 8;
    h.payloadOff = off + ihl;
  } else {
    transport(d[9], d + ihl, n - ihl, off + ihl, h);
  }
  return off + total;
}

std::size_t ipv6(const std::uint8_t* d, std::size_t n, std::size_t off, Headers& h) {
  if (n < 40) { h.problem = Headers::ShortIp6; return 0; }
  const std::size_t payload = be16(d + 4);
  if (payload > 0 && 40 + payload < n) n = 40 + payload;
  const std::size_t end = off + 40 + payload;
  h.v6 = true;
  h.src = d + 8;
  h.dst = d + 24;
  h.ttl = d[7];
  unsigned next = d[6];
  std::size_t at = 40;
  for (int i = 0; i < 8; ++i) {
    const bool options = next == 0 || next == 43 || next == 60 || next == 135 || next == 139 || next == 140;
    if (!options && next != 51 && next != 44) break;
    if (at + 8 > n) { h.problem = Headers::ShortExtension; return end; }
    const std::size_t size = next == 44 ? 8 : next == 51 ? (d[at + 1] + 2u) * 4u : (d[at + 1] + 1u) * 8u;
    if (at + size > n) { h.problem = Headers::ShortExtension; return end; }
    if (next == 44) {
      const unsigned field = be16(d + at + 2);
      h.fragment = (field & 0xfff8) || (field & 1);
      if (field & 0xfff8) {
        h.ipProto = d[at];
        h.laterFragment = true;
        h.fragmentOffset = field & 0xfff8;
        h.payloadOff = off + at + 8;
        return end;
      }
    }
    next = d[at];
    at += size;
  }
  transport(next, d + at, n - at, off + at, h);
  return end;
}

}  // namespace

Headers parseHeaders(const std::uint8_t* d, std::size_t n) {
  Headers h;
  if (n < 14) { h.problem = Headers::ShortFrame; return h; }
  h.etherType = be16(d + 12);
  std::size_t off = 14;
  while ((h.etherType == 0x8100 || h.etherType == 0x88a8 || h.etherType == 0x9100) && off + 4 <= n && off < 30) {
    h.etherType = be16(d + off + 2);
    off += 4;
  }
  std::size_t end = 0;
  if (h.etherType == 0x0800) end = ipv4(d + off, n - off, off, h);
  else if (h.etherType == 0x86dd) end = ipv6(d + off, n - off, off, h);
  else if (h.etherType == 0x0806 && n - off >= 28) h.arp = d + off;
  if (h.payloadOff && end > h.payloadOff) h.length = end - h.payloadOff;
  return h;
}

}  // namespace aperture
