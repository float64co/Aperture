// (C) Float64 2016 MIT license

// HPACK decoding: the Huffman code, the integer and string encodings, and the
// static and dynamic tables of RFC 7541.

#include "app/hpack.hpp"

#include <memory>

#include "app/hpack_tables.hpp"

namespace aperture {
namespace {

// Node is a node of the Huffman decoding tree.
// Binary decoding tree built once from the RFC's code table.
struct Node {
  int child[2] = {-1, -1};
  int symbol = -1;
};

// tree builds the decoding tree on first use.
const std::vector<Node>& tree() {
  static const std::vector<Node> t = [] {
    std::vector<Node> nodes(1);
    for (int sym = 0; sym < 256; ++sym) {
      int cur = 0;
      for (int bit = hpack_tables::kHuffLen[sym] - 1; bit >= 0; --bit) {
        int b = (hpack_tables::kHuffCode[sym] >> bit) & 1;
        if (nodes[static_cast<std::size_t>(cur)].child[b] < 0) {
          nodes[static_cast<std::size_t>(cur)].child[b] = static_cast<int>(nodes.size());
          nodes.emplace_back();
        }
        cur = nodes[static_cast<std::size_t>(cur)].child[b];
      }
      nodes[static_cast<std::size_t>(cur)].symbol = sym;
    }
    return nodes;
  }();
  return t;
}

// readInt reads an integer with an N-bit prefix (RFC 7541, section 5.1).
bool readInt(const std::uint8_t*& p, const std::uint8_t* end, int prefix, std::uint64_t& v) {
  if (p >= end) return false;
  const unsigned mask = (1u << prefix) - 1;
  v = *p++ & mask;
  if (v < mask) return true;
  int shift = 0;
  while (p < end) {
    std::uint8_t b = *p++;
    v += static_cast<std::uint64_t>(b & 0x7f) << shift;
    if (!(b & 0x80)) return v < (1ull << 32);
    shift += 7;
    if (shift > 28) return false;
  }
  return false;
}

// readString reads a length-prefixed string, Huffman-coded or not.
bool readString(const std::uint8_t*& p, const std::uint8_t* end, std::string& out) {
  if (p >= end) return false;
  bool huff = *p & 0x80;
  std::uint64_t len;
  if (!readInt(p, end, 7, len) || len > static_cast<std::uint64_t>(end - p)) return false;
  bool ok = true;
  if (huff) ok = huffmanDecode(p, static_cast<std::size_t>(len), out);
  else out.assign(reinterpret_cast<const char*>(p), static_cast<std::size_t>(len));
  p += len;
  return ok;
}

}  // namespace

// huffmanDecode walks the tree bit by bit.
bool huffmanDecode(const std::uint8_t* d, std::size_t n, std::string& out) {
  out.clear();
  const auto& t = tree();
  int cur = 0, bitsSinceSymbol = 0;
  bool onesOnly = true;
  for (std::size_t i = 0; i < n; ++i) {
    for (int bit = 7; bit >= 0; --bit) {
      int b = (d[i] >> bit) & 1;
      cur = t[static_cast<std::size_t>(cur)].child[b];
      if (cur < 0) return false;  // also catches the EOS code, which is not in the table
      ++bitsSinceSymbol;
      onesOnly = onesOnly && b;
      if (t[static_cast<std::size_t>(cur)].symbol >= 0) {
        out.push_back(static_cast<char>(t[static_cast<std::size_t>(cur)].symbol));
        cur = 0;
        bitsSinceSymbol = 0;
        onesOnly = true;
      }
    }
  }
  return bitsSinceSymbol < 8 && onesOnly;  // padding must be a strict prefix of EOS (all ones)
}

// HpackDecoder::lookup resolves an index: 1-61 is the fixed table, above that the
// dynamic one, newest first.
bool HpackDecoder::lookup(std::size_t index, Header& h) const {
  if (index == 0) return false;
  if (index <= 61) {
    h = {hpack_tables::kStatic[index - 1].name, hpack_tables::kStatic[index - 1].value};
    return true;
  }
  index -= 62;
  if (index >= dyn_.size()) return false;
  h = dyn_[index];
  return true;
}

// HpackDecoder::add inserts a header, evicting the oldest to make room. Each
// entry is charged 32 bytes of overhead, as the RFC specifies.
void HpackDecoder::add(const Header& h) {
  std::size_t sz = h.first.size() + h.second.size() + 32;
  while (!dyn_.empty() && size_ + sz > limit_) {
    size_ -= dyn_.back().first.size() + dyn_.back().second.size() + 32;
    dyn_.pop_back();
  }
  if (sz <= limit_) {
    dyn_.push_front(h);
    size_ += sz;
  }
}

// HpackDecoder::decode handles the four representations, told apart by the top
// bits of the first byte.
bool HpackDecoder::decode(const std::uint8_t* d, std::size_t n, std::vector<Header>& out) {
  const std::uint8_t* p = d;
  const std::uint8_t* end = d + n;
  while (p < end) {
    std::uint8_t b = *p;
    Header h;
    if (b & 0x80) {  // indexed header field
      std::uint64_t idx;
      if (!readInt(p, end, 7, idx) || !lookup(static_cast<std::size_t>(idx), h)) return false;
      out.push_back(h);
    } else if ((b & 0xe0) == 0x20) {  // dynamic table size update
      std::uint64_t sz;
      if (!readInt(p, end, 5, sz) || sz > max_) return false;
      limit_ = static_cast<std::size_t>(sz);
      while (!dyn_.empty() && size_ > limit_) {
        size_ -= dyn_.back().first.size() + dyn_.back().second.size() + 32;
        dyn_.pop_back();
      }
    } else {  // literal: with incremental indexing (01), without (0000), never indexed (0001)
      const bool indexed = (b & 0xc0) == 0x40;
      std::uint64_t idx;
      if (!readInt(p, end, indexed ? 6 : 4, idx)) return false;
      if (idx) {
        Header nameOnly;
        if (!lookup(static_cast<std::size_t>(idx), nameOnly)) return false;
        h.first = nameOnly.first;
      } else if (!readString(p, end, h.first)) {
        return false;
      }
      if (!readString(p, end, h.second)) return false;
      if (indexed) add(h);
      out.push_back(h);
    }
  }
  return true;
}

}  // namespace aperture
