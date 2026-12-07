// (C) Float64 2016 MIT license

// RDP connection setup, which names the user before encryption starts.

#include <string>

#include "dissect/ber.hpp"
#include "dissect/common.hpp"
#include "dissect/dissectors.hpp"

namespace aperture {
namespace dissect {

bool analyzeRdp(const u8* d, std::size_t n, PacketInfo& p) {
  if (!onPort(p, 3389)) return false;
  Reader r(d, n);
  if (r.u8() != 3 || r.u8() != 0) return false;
  r.skip(2);                 // TPKT length
  const unsigned li = r.u8();  // X.224 length indicator
  const unsigned code = r.u8() & 0xf0;
  if (!r.ok() || li < 2) return false;
  p.proto = "RDP";
  const std::string kind = code == 0xe0 ? "connection request" : code == 0xd0 ? "connection confirm" : code == 0x80 ? "disconnect" : "data";
  p.summary = kind;
  field(p, "rdp.type", kind);
  p.notes.push_back("RDP " + kind);
  if (code != 0xe0 && code != 0xd0) return true;
  r.skip(5);  // destination and source references, class
  Reader rest = r.sub(li - 6 < r.left() ? li - 6 : r.left());
  if (rest.peek() == 'C') {  // "Cookie: mstshash=name\r\n"
    const std::string line = rest.str(rest.left());
    const std::size_t eq = line.find("mstshash="), end = line.find("\r\n");
    if (eq != std::string::npos && end != std::string::npos && end > eq) {
      const std::string user = line.substr(eq + 9, end - eq - 9);
      field(p, "rdp.user", user);
      p.notes.push_back("  user name sent in the clear: " + user);
      p.summary += "  user " + user;
      rest = Reader(d + (n - r.left()) - (line.size() - end - 2), line.size() - end - 2);
    }
  }
  const unsigned type = rest.u8();
  rest.skip(3);
  const std::uint32_t protocols = rest.u32le();
  if (rest.ok() && (type == 1 || type == 2)) {
    const std::string sec = protocols == 0 ? "standard RDP security (weak)" : protocols & 2 ? "CredSSP (NLA)" : protocols & 1 ? "TLS" : "protocol " + num(protocols);
    field(p, "rdp.security", sec);
    p.notes.push_back(std::string(type == 1 ? "  offers " : "  selected ") + sec);
  }
  return true;
}

}  // namespace dissect
}  // namespace aperture
