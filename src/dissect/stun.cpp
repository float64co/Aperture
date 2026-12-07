// (C) Float64 2016 MIT license

// STUN (and TURN), used by voice and video to get through NAT.

#include <string>

#include "dissect/ber.hpp"
#include "dissect/common.hpp"
#include "dissect/dissectors.hpp"

namespace aperture {
namespace dissect {

bool analyzeStun(const u8* d, std::size_t n, PacketInfo& p) {
  Reader r(d, n);
  const unsigned type = r.u16(), length = r.u16();
  const std::uint32_t cookie = r.u32();
  if (!r.ok() || (type & 0xc000) || (length & 3) || cookie != 0x2112a442) return false;
  r.skip(12);  // transaction id
  const unsigned method = (type & 0xf) | ((type >> 1) & 0x70) | ((type >> 2) & 0xf80);
  const unsigned cls = ((type >> 4) & 1) | ((type >> 7) & 2);
  static const char* classes[] = {"request", "indication", "success response", "error response"};
  const std::string name = method == 1 ? "Binding" : method == 3 ? "Allocate" : method == 4 ? "Refresh" : method == 6 ? "Send"
                           : method == 7 ? "Data" : method == 8 ? "CreatePermission" : method == 9 ? "ChannelBind" : "method " + num(method);
  p.proto = "STUN";
  p.summary = name + " " + classes[cls];
  field(p, "stun.type", p.summary);
  p.notes.push_back("STUN " + p.summary);
  Reader attrs = r.sub(length);
  for (int i = 0; i < 32 && attrs.left() >= 4; ++i) {
    const unsigned at = attrs.u16(), len = attrs.u16();
    Reader v = attrs.sub(len);
    attrs.skip((4 - len % 4) % 4);
    if (at == 0x0006 || at == 0x8022) {
      const std::string s = v.str(v.left() < 128 ? v.left() : 128);
      field(p, at == 6 ? "stun.username" : "stun.software", s);
      p.notes.push_back((at == 6 ? "  username: " : "  software: ") + s);
    } else if (at == 0x0020 && v.left() >= 8) {  // XOR-MAPPED-ADDRESS, IPv4 only
      v.skip(1);
      const unsigned family = v.u8(), port = v.u16() ^ 0x2112u;
      const std::uint32_t a = v.u32() ^ cookie;
      if (family != 1) continue;
      const u8 b[4] = {static_cast<u8>(a >> 24), static_cast<u8>(a >> 16), static_cast<u8>(a >> 8), static_cast<u8>(a)};
      const std::string mapped = fmtV4(b) + ":" + num(port);
      field(p, "stun.mapped", mapped);
      p.notes.push_back("  your address as seen by the server: " + mapped);
      p.summary += "  " + mapped;
    } else if (at == 0x0009 && v.left() >= 4) {
      v.skip(2);
      const unsigned hundreds = v.u8() & 7;
      const unsigned code = hundreds * 100 + v.u8();
      field(p, "stun.error", code);
      p.notes.push_back("  error " + num(code));
    }
  }
  return true;
}

}  // namespace dissect
}  // namespace aperture
