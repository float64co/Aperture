// (C) Float64 2016 MIT license
#pragma once
// Minimal MD5 (used only for JA3 TLS fingerprints; not for security).
#include <cmath>
#include <cstdint>
#include <string>

namespace aperture {

// md5hex returns the MD5 digest of msg as 32 lower-case hex digits, following
// RFC 1321: pad to a multiple of 64 bytes, append the bit length, then run 64
// rounds per block.
inline std::string md5hex(const std::string& msg) {
  static const int s[64] = {7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9,
                            14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
                            4, 11, 16, 23, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21};
  std::uint32_t K[64];
  for (int i = 0; i < 64; ++i)
    K[i] = static_cast<std::uint32_t>(std::floor(std::fabs(std::sin(i + 1.0)) * 4294967296.0));
  std::uint32_t a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
  std::string m = msg;
  m.push_back(static_cast<char>(0x80));
  while (m.size() % 64 != 56) m.push_back(0);
  std::uint64_t bits = static_cast<std::uint64_t>(msg.size()) * 8;
  for (int i = 0; i < 8; ++i) m.push_back(static_cast<char>((bits >> (8 * i)) & 0xff));
  for (std::size_t off = 0; off < m.size(); off += 64) {
    std::uint32_t M[16];
    for (int j = 0; j < 16; ++j) {
      const unsigned char* q = reinterpret_cast<const unsigned char*>(m.data()) + off + 4 * j;
      M[j] = std::uint32_t(q[0]) | (std::uint32_t(q[1]) << 8) | (std::uint32_t(q[2]) << 16) | (std::uint32_t(q[3]) << 24);
    }
    std::uint32_t A = a0, B = b0, C = c0, D = d0;
    for (int i = 0; i < 64; ++i) {
      std::uint32_t F;
      int g;
      if (i < 16) { F = (B & C) | (~B & D); g = i; }
      else if (i < 32) { F = (D & B) | (~D & C); g = (5 * i + 1) % 16; }
      else if (i < 48) { F = B ^ C ^ D; g = (3 * i + 5) % 16; }
      else { F = C ^ (B | ~D); g = (7 * i) % 16; }
      F = F + A + K[i] + M[g];
      A = D; D = C; C = B;
      B = B + ((F << s[i]) | (F >> (32 - s[i])));
    }
    a0 += A; b0 += B; c0 += C; d0 += D;
  }
  static const char* hexd = "0123456789abcdef";
  std::string out;
  for (std::uint32_t v : {a0, b0, c0, d0})
    for (int i = 0; i < 4; ++i) {
      unsigned b = (v >> (8 * i)) & 0xff;
      out.push_back(hexd[b >> 4]);
      out.push_back(hexd[b & 15]);
    }
  return out;
}

}  // namespace aperture
