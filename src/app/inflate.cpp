// (C) Float64 2016 MIT license

// A small DEFLATE decompressor, so that the project needs no zlib.
//
// Output is capped, which defends against "decompression bombs": tiny inputs
// that expand enormously.

#include "app/inflate.hpp"

#include <cstdint>
#include <vector>

namespace aperture {
namespace {

// Bits reads the input least significant bit first. Reading past the end sets
// eof and does not fail by itself.
struct Bits {
  const std::uint8_t* p;
  std::size_t n, pos = 0;  // pos in bits
  bool eof = false;
  unsigned get(int count) {
    unsigned v = 0;
    for (int i = 0; i < count; ++i) {
      if (pos >> 3 >= n) { eof = true; return v; }
      v |= ((p[pos >> 3] >> (pos & 7)) & 1u) << i;
      ++pos;
    }
    return v;
  }
};

// Huffman is a canonical code stored as the number of codes of each length plus
// the symbols in order, which is all decoding needs.
struct Huffman {
  std::uint16_t count[16] = {0};
  std::vector<std::uint16_t> symbol;
  bool build(const std::uint8_t* lengths, int n) {
    for (auto& c : count) c = 0;
    for (int i = 0; i < n; ++i) ++count[lengths[i]];
    count[0] = 0;
    int left = 1;
    for (int len = 1; len < 16; ++len) {
      left <<= 1;
      left -= count[len];
      if (left < 0) return false;  // over-subscribed
    }
    std::uint16_t offs[16];
    offs[1] = 0;
    for (int len = 1; len < 15; ++len) offs[len + 1] = static_cast<std::uint16_t>(offs[len] + count[len]);
    symbol.assign(static_cast<std::size_t>(n), 0);
    for (int i = 0; i < n; ++i) if (lengths[i]) symbol[offs[lengths[i]]++] = static_cast<std::uint16_t>(i);
    return true;
  }
  int decode(Bits& b) const {
    int code = 0, first = 0, index = 0;
    for (int len = 1; len < 16; ++len) {
      code |= static_cast<int>(b.get(1));
      if (b.eof) return -1;
      int c = count[len];
      if (code - c < first) return symbol[static_cast<std::size_t>(index + (code - first))];
      index += c;
      first += c;
      first <<= 1;
      code <<= 1;
    }
    return -1;
  }
};

// Base values and extra bit counts for match lengths and distances (RFC 1951,
// section 3.2.5).
const std::uint16_t kLenBase[] = {3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
const std::uint16_t kLenExtra[] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
const std::uint16_t kDistBase[] = {1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577};
const std::uint16_t kDistExtra[] = {0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13};

// codes decodes the literals and back-references of one block.
bool codes(Bits& b, std::string& out, const Huffman& lit, const Huffman& dist, std::size_t maxOut) {
  for (;;) {
    int sym = lit.decode(b);
    if (sym < 0) return false;
    if (sym < 256) {
      out.push_back(static_cast<char>(sym));
    } else if (sym == 256) {
      return true;
    } else {
      sym -= 257;
      if (sym >= 29) return false;
      int len = kLenBase[sym] + static_cast<int>(b.get(kLenExtra[sym]));
      int ds = dist.decode(b);
      if (ds < 0 || ds >= 30) return false;
      std::size_t d = kDistBase[ds] + b.get(kDistExtra[ds]);
      if (b.eof || d > out.size()) return false;
      for (int i = 0; i < len; ++i) out.push_back(out[out.size() - d]);
    }
    if (out.size() > maxOut) return false;
  }
}

}  // namespace

// inflateRaw decodes blocks of the three kinds: stored, fixed Huffman and
// dynamic Huffman.
bool inflateRaw(const std::string& in, std::string& out, std::size_t maxOut) {
  Bits b{reinterpret_cast<const std::uint8_t*>(in.data()), in.size()};
  out.clear();
  bool last;
  do {
    last = b.get(1);
    unsigned type = b.get(2);
    if (b.eof) return false;
    if (type == 0) {
      b.pos = (b.pos + 7) & ~std::size_t(7);
      std::size_t at = b.pos >> 3;
      if (at + 4 > in.size()) return false;
      unsigned len = static_cast<std::uint8_t>(in[at]) | (static_cast<unsigned>(static_cast<std::uint8_t>(in[at + 1])) << 8);
      unsigned nlen = static_cast<std::uint8_t>(in[at + 2]) | (static_cast<unsigned>(static_cast<std::uint8_t>(in[at + 3])) << 8);
      if ((len ^ 0xffff) != nlen || at + 4 + len > in.size()) return false;
      out.append(in, at + 4, len);
      b.pos += (4 + static_cast<std::size_t>(len)) * 8;
    } else if (type == 1 || type == 2) {
      Huffman lit, dist;
      std::uint8_t lengths[320] = {0};
      if (type == 1) {
        for (int i = 0; i < 144; ++i) lengths[i] = 8;
        for (int i = 144; i < 256; ++i) lengths[i] = 9;
        for (int i = 256; i < 280; ++i) lengths[i] = 7;
        for (int i = 280; i < 288; ++i) lengths[i] = 8;
        lit.build(lengths, 288);
        std::uint8_t dl[30];
        for (auto& x : dl) x = 5;
        dist.build(dl, 30);
      } else {
        int nlen = static_cast<int>(b.get(5)) + 257, ndist = static_cast<int>(b.get(5)) + 1, ncode = static_cast<int>(b.get(4)) + 4;
        if (nlen > 286 || ndist > 30) return false;
        static const int order[19] = {16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};
        std::uint8_t cl[19] = {0};
        for (int i = 0; i < ncode; ++i) cl[order[i]] = static_cast<std::uint8_t>(b.get(3));
        Huffman clh;
        if (!clh.build(cl, 19)) return false;
        int idx = 0;
        while (idx < nlen + ndist) {
          int sym = clh.decode(b);
          if (sym < 0) return false;
          if (sym < 16) lengths[idx++] = static_cast<std::uint8_t>(sym);
          else {
            int rep, val = 0;
            if (sym == 16) { if (idx == 0) return false; val = lengths[idx - 1]; rep = 3 + static_cast<int>(b.get(2)); }
            else if (sym == 17) rep = 3 + static_cast<int>(b.get(3));
            else rep = 11 + static_cast<int>(b.get(7));
            if (idx + rep > nlen + ndist) return false;
            while (rep--) lengths[idx++] = static_cast<std::uint8_t>(val);
          }
        }
        if (!lit.build(lengths, nlen) || !dist.build(lengths + nlen, ndist)) return false;
      }
      if (!codes(b, out, lit, dist, maxOut)) return false;
    } else {
      return false;
    }
  } while (!last);
  return true;
}

// gunzip skips the gzip header and its optional fields.
bool gunzip(const std::string& in, std::string& out, std::size_t maxOut) {
  out.clear();
  if (in.size() < 18 || static_cast<std::uint8_t>(in[0]) != 0x1f || static_cast<std::uint8_t>(in[1]) != 0x8b || in[2] != 8) return false;
  unsigned flags = static_cast<std::uint8_t>(in[3]);
  std::size_t pos = 10;
  if (flags & 4) {
    if (pos + 2 > in.size()) return false;
    pos += 2 + (static_cast<std::uint8_t>(in[pos]) | (static_cast<std::size_t>(static_cast<std::uint8_t>(in[pos + 1])) << 8));
  }
  for (int bit : {8, 16}) if (flags & bit) { while (pos < in.size() && in[pos]) ++pos; ++pos; }
  if (flags & 2) pos += 2;
  if (pos >= in.size()) return false;
  // The 8-byte trailer (CRC32 + size) is ignored; truncated captures still yield the data that is present.
  return inflateRaw(in.substr(pos), out, maxOut);
}

// zlibDecompress checks the two-byte zlib header.
bool zlibDecompress(const std::string& in, std::string& out, std::size_t maxOut) {
  out.clear();
  if (in.size() < 6 || (static_cast<std::uint8_t>(in[0]) & 0x0f) != 8) return false;
  if (((static_cast<unsigned>(static_cast<std::uint8_t>(in[0])) << 8) | static_cast<std::uint8_t>(in[1])) % 31 != 0) return false;
  return inflateRaw(in.substr(2), out, maxOut);
}

}  // namespace aperture
