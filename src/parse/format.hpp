// (C) Float64 2016 MIT license
#pragma once
// Small byte/address formatting helpers shared by the decoder and the analyzer.
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <sstream>
#include <string>

namespace aperture {
namespace fmt {

using u8 = std::uint8_t;

// be16 and be32 read big-endian (network order) integers. The caller must
// already have checked that enough bytes remain.
inline unsigned be16(const u8* p) { return (unsigned(p[0]) << 8) | p[1]; }
inline std::uint32_t be32(const u8* p) {
  return (std::uint32_t(p[0]) << 24) | (std::uint32_t(p[1]) << 16) | (std::uint32_t(p[2]) << 8) | p[3];
}

// hex formats v as zero-padded lower-case hexadecimal.
inline std::string hex(unsigned v, int width) {
  char b[16];
  std::snprintf(b, sizeof b, "%0*x", width, v);
  return b;
}

// fmtMac, fmtV4 and fmtV6 render 6, 4 and 16 raw bytes as address text.
inline std::string fmtMac(const u8* p) {
  char b[24];
  std::snprintf(b, sizeof b, "%02x:%02x:%02x:%02x:%02x:%02x", p[0], p[1], p[2], p[3], p[4], p[5]);
  return b;
}

inline std::string fmtV4(const u8* p) {
  char b[20];
  std::snprintf(b, sizeof b, "%u.%u.%u.%u", p[0], p[1], p[2], p[3]);
  return b;
}

// fmtV6 follows the usual compression rule: the longest run of two or more zero
// groups becomes "::". Filters rely on this form being canonical.
inline std::string fmtV6(const u8* p) {
  unsigned g[8];
  for (int i = 0; i < 8; ++i) g[i] = be16(p + 2 * i);
  int bestS = -1, bestL = 0;
  for (int i = 0; i < 8;) {
    if (g[i] == 0) {
      int j = i;
      while (j < 8 && g[j] == 0) ++j;
      if (j - i > bestL) { bestS = i; bestL = j - i; }
      i = j;
    } else {
      ++i;
    }
  }
  if (bestL < 2) bestS = -1;
  std::ostringstream o;
  o << std::hex;
  bool gap = false;
  for (int i = 0; i < 8;) {
    if (i == bestS) { o << "::"; i += bestL; gap = true; continue; }
    if (i > 0 && !gap) o << ':';
    gap = false;
    o << g[i++];
  }
  return o.str();
}

// Decodes standard base64 (ignores whitespace/padding); returns false on bad input.
inline bool base64Decode(const std::string& in, std::string& out) {
  out.clear();
  unsigned acc = 0;
  int bits = 0;
  for (char ch : in) {
    int v;
    if (ch >= 'A' && ch <= 'Z') v = ch - 'A';
    else if (ch >= 'a' && ch <= 'z') v = ch - 'a' + 26;
    else if (ch >= '0' && ch <= '9') v = ch - '0' + 52;
    else if (ch == '+') v = 62;
    else if (ch == '/') v = 63;
    else if (ch == '=' || ch == ' ' || ch == '\r' || ch == '\n') continue;
    else return false;
    acc = (acc << 6) | static_cast<unsigned>(v);
    bits += 6;
    if (bits >= 8) { bits -= 8; out.push_back(static_cast<char>((acc >> bits) & 0xff)); }
  }
  return true;
}

// Packet text is untrusted: before it reaches a terminal or a text file, replace control characters
// (including UTF-8 encoded C1 codes) so it cannot carry escape sequences.
inline std::string printable(const std::string& in) {
  std::string out;
  for (std::size_t i = 0; i < in.size(); ++i) {
    const unsigned char c = static_cast<unsigned char>(in[i]);
    const unsigned char n = i + 1 < in.size() ? static_cast<unsigned char>(in[i + 1]) : 0;
    if (c == 0xc2 && n >= 0x80 && n <= 0x9f) { out += '.'; ++i; }
    else out += (c < 0x20 && c != '\t') || c == 0x7f ? '.' : static_cast<char>(c);
  }
  return out;
}

// urlDecode reverses application/x-www-form-urlencoded escaping. Malformed
// escapes are copied through unchanged.
inline std::string urlDecode(const std::string& in) {
  std::string out;
  for (std::size_t i = 0; i < in.size(); ++i) {
    if (in[i] == '+') out += ' ';
    else if (in[i] == '%' && i + 2 < in.size() + 0 && std::isxdigit(static_cast<unsigned char>(in[i + 1])) &&
             std::isxdigit(static_cast<unsigned char>(in[i + 2]))) {
      out += static_cast<char>(std::stoi(in.substr(i + 1, 2), nullptr, 16));
      i += 2;
    } else out += in[i];
  }
  return out;
}

}  // namespace fmt
}  // namespace aperture
