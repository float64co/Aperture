// (C) Float64 2016 MIT license

// The link, network and transport layers.
//
// Each decodeXxx function receives a pointer to the start of its own header and
// the number of bytes left. It appends one or more human-readable lines to
// PacketInfo::detail, records the raw facts, and hands the rest to the next
// layer. Offsets are kept relative to the start of the frame so that callers can
// find the payload again later.

#include "parse/decode.hpp"

#include "dissect/dissectors.hpp"
#include "parse/analyze.hpp"
#include "parse/format.hpp"

namespace aperture {
namespace {

using namespace fmt;

// tcpFlagNames renders the TCP flag byte as "SYN,ACK", or "none".
std::string tcpFlagNames(unsigned f) {
  static const struct { unsigned bit; const char* name; } names[] = {
      {0x02, "SYN"}, {0x10, "ACK"}, {0x01, "FIN"}, {0x04, "RST"}, {0x08, "PSH"}, {0x20, "URG"}};
  std::string s;
  for (auto& n : names)
    if (f & n.bit) { if (!s.empty()) s += ','; s += n.name; }
  return s.empty() ? "none" : s;
}

// decodeL4 decodes the transport header (TCP, UDP, ICMP or ICMPv6) and records
// where the payload begins.
// d points at the L4 header, n bytes remain, off is d's offset within the frame.
void decodeL4(unsigned ipProto, const u8* d, std::size_t n, std::size_t off, PacketInfo& p, bool v6) {
  auto num = [](unsigned v) { return std::to_string(v); };
  p.ipProto = static_cast<int>(ipProto);
  switch (ipProto) {
    case 6: {
      p.proto = "TCP";
      if (n < 20) { p.summary = "truncated TCP"; return; }
      std::size_t hl = static_cast<std::size_t>(d[12] >> 4) * 4;
      if (hl < 20 || hl > n) { p.summary = "bad TCP header length"; return; }
      p.hasPorts = true;
      p.sport = be16(d);
      p.dport = be16(d + 2);
      p.tcpFlags = d[13];
      p.tcpSeq = be32(d + 4);
      p.tcpAck = be32(d + 8);
      p.tcpWin = be16(d + 14);
      p.payloadOff = off + hl;
      p.payloadLen = n - hl;
      std::string fl = tcpFlagNames(d[13]);
      p.detail.push_back("TCP: " + num(p.sport) + " -> " + num(p.dport) + "  flags [" + fl + "]");
      p.detail.push_back("     seq " + std::to_string(be32(d + 4)) + "  ack " + std::to_string(be32(d + 8)) +
                         "  win " + num(be16(d + 14)) + "  hdr " + std::to_string(hl) + "B");
      p.summary = num(p.sport) + " -> " + num(p.dport) + " [" + fl + "]";
      if (p.payloadLen) p.summary += " len " + std::to_string(p.payloadLen);
      break;
    }
    case 17: {
      p.proto = "UDP";
      if (n < 8) { p.summary = "truncated UDP"; return; }
      p.hasPorts = true;
      p.sport = be16(d);
      p.dport = be16(d + 2);
      p.payloadOff = off + 8;
      p.payloadLen = n - 8;
      p.detail.push_back("UDP: " + num(p.sport) + " -> " + num(p.dport) + "  length " + num(be16(d + 4)));
      p.summary = num(p.sport) + " -> " + num(p.dport) + " len " + std::to_string(p.payloadLen);
      break;
    }
    case 1:
    case 58: {
      p.proto = v6 ? "ICMPv6" : "ICMP";
      if (n < 2) { p.summary = "truncated ICMP"; return; }
      p.icmpType = d[0];
      std::size_t hl = n < 8 ? n : 8;
      p.payloadOff = off + hl;
      p.payloadLen = n - hl;
      p.detail.push_back(p.proto + ": type " + num(d[0]) + " code " + num(d[1]));
      p.summary = "type " + num(d[0]) + " code " + num(d[1]);
      break;
    }
    default:
      p.proto = "IP/" + std::to_string(ipProto);
      p.summary = "protocol " + std::to_string(ipProto);
      p.payloadOff = off;
      p.payloadLen = n;
  }
}

// markFirstFragment keeps the ports of a first fragment but not its payload,
// which is analysed once, when the datagram has been reassembled.
void markFirstFragment(PacketInfo& p) {
  p.payloadLen = 0;
  p.summary += "  (first fragment)";
}

// decodeIPv4 decodes an IPv4 header. Only the first fragment of a datagram
// carries a transport header, so later fragments stop here.
void decodeIPv4(const u8* d, std::size_t n, std::size_t off, PacketInfo& p) {
  if (n < 20) { p.proto = "IPv4"; p.summary = "truncated IPv4"; return; }
  std::size_t ihl = (d[0] & 0x0f) * 4u;
  if (ihl < 20 || ihl > n) { p.proto = "IPv4"; p.summary = "bad IPv4 header length"; return; }
  std::size_t total = be16(d + 2);
  if (total >= ihl && total < n) n = total;  // strip Ethernet padding
  p.src = fmtV4(d + 12);
  p.dst = fmtV4(d + 16);
  p.ttl = d[8];
  unsigned fragField = be16(d + 6);
  std::string flags;
  if (fragField & 0x4000) flags += "DF ";
  if (fragField & 0x2000) flags += "MF ";
  p.detail.push_back("IPv4: " + p.src + " -> " + p.dst + "  ttl " + std::to_string(d[8]) + "  proto " +
                     std::to_string(d[9]) + "  total " + std::to_string(total));
  p.detail.push_back("      id 0x" + hex(be16(d + 4), 4) + "  " + flags + "frag-off " +
                     std::to_string(fragField & 0x1fff) + "  tos 0x" + hex(d[1], 2));
  p.fragment = fragField & 0x3fff;
  if ((fragField & 0x1fff) != 0) {
    p.ipProto = d[9];
    p.proto = "IPv4";
    p.summary = "fragment, offset " + std::to_string((fragField & 0x1fff) * 8);
    p.payloadOff = off + ihl;
    p.payloadLen = n - ihl;
    return;
  }
  decodeL4(d[9], d + ihl, n - ihl, off + ihl, p, false);
  if (p.fragment) markFirstFragment(p);
}

// decodeIPv6 decodes the IPv6 header and steps over any extension headers to
// reach the transport header.
void decodeIPv6(const u8* d, std::size_t n, std::size_t off, PacketInfo& p) {
  if (n < 40) { p.proto = "IPv6"; p.summary = "truncated IPv6"; return; }
  std::size_t pl = be16(d + 4);
  if (pl > 0 && 40 + pl < n) n = 40 + pl;
  p.v6 = true;
  p.src = fmtV6(d + 8);
  p.dst = fmtV6(d + 24);
  p.ttl = d[7];
  p.detail.push_back("IPv6: " + p.src + " -> " + p.dst + "  next " + std::to_string(d[6]) + "  hop " +
                     std::to_string(d[7]));

  unsigned next = d[6];
  std::size_t at = 40;
  for (int i = 0; i < 8; ++i) {
    // hop-by-hop, routing, destination options, mobility, HIP, shim6, and AH
    const bool options = next == 0 || next == 43 || next == 60 || next == 135 || next == 139 || next == 140;
    if (!options && next != 51 && next != 44) break;
    if (at + 8 > n) { p.proto = "IPv6"; p.summary = "truncated extension header"; return; }
    const std::size_t size = next == 44 ? 8 : next == 51 ? (d[at + 1] + 2u) * 4u : (d[at + 1] + 1u) * 8u;
    if (at + size > n) { p.proto = "IPv6"; p.summary = "truncated extension header"; return; }
    p.detail.push_back("      extension header " + std::to_string(next) + "  " + std::to_string(size) + "B");
    if (next == 44) {
      const unsigned field = be16(d + at + 2);
      p.fragment = (field & 0xfff8) || (field & 1);  // an "atomic" fragment is already whole
      if (field & 0xfff8) {
        p.ipProto = d[at];
        p.proto = "IPv6";
        p.summary = "fragment, offset " + std::to_string(field & 0xfff8);
        p.payloadOff = off + at + 8;
        p.payloadLen = n - at - 8;
        return;
      }
    }
    next = d[at];
    at += size;
  }
  decodeL4(next, d + at, n - at, off + at, p, true);
  if (p.fragment) markFirstFragment(p);
}

// decodeArp decodes an Ethernet/IPv4 ARP request or reply.
void decodeArp(const u8* d, std::size_t n, PacketInfo& p) {
  p.proto = "ARP";
  if (n < 28) { p.summary = "truncated ARP"; return; }
  unsigned op = be16(d + 6);
  p.src = fmtV4(d + 14);
  p.dst = fmtV4(d + 24);
  p.detail.push_back("ARP: op " + std::to_string(op) + "  sender " + fmtMac(d + 8) + " / " + p.src +
                     "  target " + fmtMac(d + 18) + " / " + p.dst);
  if (op == 1) p.summary = "Who has " + p.dst + "? Tell " + p.src;
  else if (op == 2) p.summary = p.src + " is at " + fmtMac(d + 8);
  else p.summary = "op " + std::to_string(op);
}

}  // namespace

// decode is the entry point: Ethernet first (with any VLAN tags), then
// dispatch on the EtherType, then application-level analysis.
PacketInfo decode(const u8* d, std::size_t n, std::size_t wireLen, bool analyse) {
  PacketInfo p;
  if (n < 14) { p.proto = "?"; p.summary = "truncated frame"; return p; }
  p.src = fmtMac(d + 6);
  p.dst = fmtMac(d);
  unsigned et = be16(d + 12);
  std::size_t off = 14;
  p.detail.push_back("Ethernet: " + p.src + " -> " + p.dst + "  type 0x" + hex(et, 4));
  while ((et == 0x8100 || et == 0x88a8 || et == 0x9100) && off + 4 <= n && off < 30) {  // 802.1Q, QinQ
    p.detail.push_back("VLAN: id " + std::to_string(be16(d + off) & 0x0fff));
    et = be16(d + off + 2);
    off += 4;
  }
  switch (et) {
    case 0x0800: decodeIPv4(d + off, n - off, off, p); break;
    case 0x86dd: decodeIPv6(d + off, n - off, off, p); break;
    case 0x0806: decodeArp(d + off, n - off, p); break;
    case 0x88cc: dissect::analyzeLldp(d + off, n - off, p); break;
    default:
      // CDP uses an 802.3 length in place of the type, then an LLC/SNAP header.
      if (et <= 1500 && off + 8 <= n && d[off] == 0xaa && d[off + 1] == 0xaa && be32(d + off + 2) == 0x0300000c && be16(d + off + 6) == 0x2000 &&
          dissect::analyzeCdp(d + off + 8, n - off - 8, p))
        break;
      p.proto = "ETH";
      p.summary = "ethertype 0x" + hex(et, 4);
  }
  if (analyse) analyze(d, n, wireLen, p);
  return p;
}

}  // namespace aperture
