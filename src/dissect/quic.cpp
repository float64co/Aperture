// (C) Float64 2016 MIT license

// QUIC headers (the Initial is decrypted by app/quic_initial).

#include <algorithm>
#include <cctype>
#include <cstring>
#include <string>
#include <vector>

#include "dissect/common.hpp"
#include "dissect/dissectors.hpp"

namespace aperture {
namespace dissect {
// analyzeQuic recognises QUIC on UDP port 443.
//
// A long header (high bit set) is used during the handshake and carries the
// version and connection ids. A short header means established, encrypted data,
// about which nothing more can be said.
bool analyzeQuic(const u8* d, std::size_t n, PacketInfo& p) {
  if (p.ipProto != 17 || (p.sport != 443 && p.dport != 443) || n < 6) return false;
  if (d[0] & 0x80) {  // long header
    std::uint32_t ver = be32(d + 1);
    unsigned dcl = d[5];
    if (6 + dcl + 1 > n) return false;
    unsigned scl = d[6 + dcl];
    std::string vname = ver == 0 ? "version negotiation" : ver == 1 ? "v1 (RFC 9000)" : ver == 0x6b3343cf ? "v2 (RFC 9369)"
                        : (ver >> 8) == 0xff0000 ? "draft-" + num(ver & 0xff) : "0x" + hex(ver, 8);
    static const char* t1[] = {"Initial", "0-RTT", "Handshake", "Retry"};
    std::string type = ver == 0 ? "Version Negotiation" : t1[(d[0] >> 4) & 3];
    p.proto = "QUIC";
    p.summary = type + "  " + vname;
    p.notes.push_back("QUIC long header: " + type + ", version " + vname);
    p.notes.push_back("  destination conn id " + num(dcl) + " bytes, source conn id " + num(scl) + " bytes");
    if (type == "Initial")
      p.notes.push_back("  HTTP/3 likely. SNI is inside the encrypted Initial; not shown");
    return true;
  }
  if ((d[0] & 0xc0) == 0x40) {
    p.proto = "QUIC";
    p.summary = "short header (encrypted 1-RTT data)";
    p.notes.push_back("QUIC short header: encrypted application data (HTTP/3 most likely)");
    return true;
  }
  return false;
}

}  // namespace dissect
}  // namespace aperture
