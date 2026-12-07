// (C) Float64 2016 MIT license
#pragma once
// Address text parsing (no OS headers; works everywhere).
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

namespace aperture {

// parseIpv4 parses dotted-quad text into a host-order 32-bit value. Trailing
// characters make it fail.
inline bool parseIpv4(const std::string& s, std::uint32_t& out) {
  unsigned o[4];
  char tail;
  if (std::sscanf(s.c_str(), "%u.%u.%u.%u%c", &o[0], &o[1], &o[2], &o[3], &tail) != 4) return false;
  for (unsigned x : o) if (x > 255) return false;
  out = (o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3];
  return true;
}

// parseIpv6 parses colon-hex text, including one "::" run of zeros, into 16
// bytes. Embedded dotted-quad and zone ids are not accepted.
inline bool parseIpv6(const std::string& s, std::uint8_t out[16]) {
  if (s.find(':') == std::string::npos) return false;
  auto groups = [](const std::string& t, std::vector<unsigned>& g) {
    if (t.empty()) return true;
    std::size_t pos = 0;
    for (;;) {
      std::size_t c = t.find(':', pos);
      std::string part = t.substr(pos, c == std::string::npos ? std::string::npos : c - pos);
      if (part.empty() || part.size() > 4) return false;
      for (char ch : part) if (!std::isxdigit(static_cast<unsigned char>(ch))) return false;
      g.push_back(static_cast<unsigned>(std::stoul(part, nullptr, 16)));
      if (c == std::string::npos) break;
      pos = c + 1;
    }
    return true;
  };
  std::vector<unsigned> head, tail;
  std::size_t dc = s.find("::");
  if (dc == std::string::npos) {
    if (!groups(s, head) || head.size() != 8) return false;
  } else {
    if (s.find("::", dc + 1) != std::string::npos) return false;
    if (!groups(s.substr(0, dc), head) || !groups(s.substr(dc + 2), tail)) return false;
    if (head.size() + tail.size() > 7) return false;
  }
  unsigned g[8] = {0};
  for (std::size_t i = 0; i < head.size(); ++i) g[i] = head[i];
  for (std::size_t i = 0; i < tail.size(); ++i) g[8 - tail.size() + i] = tail[i];
  for (int i = 0; i < 8; ++i) { out[2 * i] = std::uint8_t(g[i] >> 8); out[2 * i + 1] = std::uint8_t(g[i]); }
  return true;
}

}  // namespace aperture
