// (C) Float64 2016 MIT license

// DHCP.

#include <string>

#include "dissect/common.hpp"
#include "dissect/dissectors.hpp"

namespace aperture {
namespace dissect {
// analyzeDhcp decodes a DHCP message (recognised by its magic cookie) and the
// options that say who is asking for what.
bool analyzeDhcp(const u8* d, std::size_t n, PacketInfo& p) {
  if (n < 241 || d[236] != 0x63 || d[237] != 0x82 || d[238] != 0x53 || d[239] != 0x63) return false;
  static const char* types[] = {"?", "Discover", "Offer", "Request", "Decline", "ACK", "NAK", "Release", "Inform"};
  p.proto = "DHCP";
  std::string type = "?";
  p.notes.push_back(std::string("DHCP ") + (d[0] == 1 ? "client -> server" : "server -> client") +
                    "  client MAC " + fmtMac(d + 28));
  if (be32(d + 16)) p.notes.push_back("  offered/assigned address: " + fmtV4(d + 16));
  for (std::size_t o = 240; o < n && d[o] != 255;) {
    if (d[o] == 0) { ++o; continue; }
    if (o + 2 > n || o + 2 + d[o + 1] > n) break;
    unsigned code = d[o], l = d[o + 1];
    const u8* v = d + o + 2;
    if (code == 53 && l == 1) { type = v[0] <= 8 ? types[v[0]] : "?"; p.notes.push_back("  message type: " + type); }
    else if (code == 12) field(p, "dhcp.hostname", std::string(reinterpret_cast<const char*>(v), l)), p.notes.push_back("  hostname: " + std::string(reinterpret_cast<const char*>(v), l));
    else if (code == 50 && l == 4) p.notes.push_back("  requested address: " + fmtV4(v));
    else if (code == 54 && l == 4) p.notes.push_back("  server id: " + fmtV4(v));
    else if (code == 51 && l == 4) p.notes.push_back("  lease time: " + std::to_string(be32(v)) + "s");
    else if (code == 3 && l >= 4) p.notes.push_back("  router: " + fmtV4(v));
    else if (code == 6 && l >= 4) p.notes.push_back("  DNS server: " + fmtV4(v));
    o += 2 + l;
  }
  field(p, "dhcp.type", type);
  p.summary = "DHCP " + type;
  return true;
}

}  // namespace dissect
}  // namespace aperture
