// (C) Float64 2016 MIT license

// The hex dump shown in the lower pane and the packet detail view.

#include <cstdio>

#include "parse/decode.hpp"

namespace aperture {

// hexdump produces one line per 16 bytes, with an extra gap after the eighth so
// the eye can count. Short final rows are padded to keep the ASCII aligned.
std::vector<std::string> hexdump(const std::uint8_t* d, std::size_t n) {
  std::vector<std::string> out;
  for (std::size_t i = 0; i < n; i += 16) {
    std::string line;
    char tmp[32];
    std::snprintf(tmp, sizeof tmp, "%04zx  ", i);
    line += tmp;
    for (std::size_t j = 0; j < 16; ++j) {
      if (i + j < n) {
        std::snprintf(tmp, sizeof tmp, "%02x ", d[i + j]);
        line += tmp;
      } else {
        line += "   ";
      }
      if (j == 7) line += ' ';
    }
    line += " ";
    for (std::size_t j = 0; j < 16 && i + j < n; ++j) {
      unsigned char c = d[i + j];
      line += (c >= 32 && c < 127) ? static_cast<char>(c) : '.';
    }
    out.push_back(std::move(line));
  }
  return out;
}

}  // namespace aperture
