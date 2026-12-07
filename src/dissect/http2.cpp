// (C) Float64 2016 MIT license

// Cleartext HTTP/2 (h2c).

#include <algorithm>
#include <cctype>
#include <cstring>
#include <string>
#include <vector>

#include "dissect/common.hpp"
#include "dissect/dissectors.hpp"

namespace aperture {
namespace dissect {
// analyzeHttp2 recognises the cleartext (h2c) connection preface and lists the
// frames that follow it. HTTP/2 inside TLS is handled by app/ after decryption.
bool analyzeHttp2(const u8* d, std::size_t n, PacketInfo& p) {
  static const char pre[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
  const std::size_t pl = sizeof pre - 1;
  if (p.ipProto != 6 || n < pl || std::memcmp(d, pre, pl) != 0) return false;
  static const char* names[] = {"DATA", "HEADERS", "PRIORITY", "RST_STREAM", "SETTINGS", "PUSH_PROMISE",
                                "PING", "GOAWAY", "WINDOW_UPDATE", "CONTINUATION"};
  p.proto = "HTTP2";
  p.summary = "connection preface (cleartext h2c)";
  p.notes.push_back("HTTP/2 client connection preface (cleartext h2c)");
  std::size_t pos = pl;
  std::string frames;
  for (int i = 0; i < 12 && pos + 9 <= n; ++i) {
    unsigned len = (unsigned(d[pos]) << 16) | (unsigned(d[pos + 1]) << 8) | d[pos + 2];
    unsigned t = d[pos + 3];
    frames += std::string(t < 10 ? names[t] : "?") + "(" + num(len) + "B, stream " + num(be32(d + pos + 5) & 0x7fffffff) + ")  ";
    pos += 9 + len;
  }
  if (!frames.empty()) p.notes.push_back("  frames: " + frames);
  p.notes.push_back("  header names/values are HPACK-compressed; not decoded");
  return true;
}

}  // namespace dissect
}  // namespace aperture
