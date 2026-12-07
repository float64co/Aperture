// (C) Float64 2016 MIT license
#pragma once
// HPACK (RFC 7541) header decompression for HTTP/2.
#include <cstdint>
#include <deque>
#include <string>
#include <utility>
#include <vector>

namespace aperture {

// Header is a name and a value.
using Header = std::pair<std::string, std::string>;

// HpackDecoder keeps the dynamic table for one direction of one connection, so
// blocks must be fed to it in order and none skipped.
class HpackDecoder {
 public:
  explicit HpackDecoder(std::size_t maxTableSize = 4096) : max_(maxTableSize), limit_(maxTableSize) {}
  // Decodes one complete header block. Returns false on malformed input (headers decoded so far are kept).
  bool decode(const std::uint8_t* d, std::size_t n, std::vector<Header>& out);
  // The peer's SETTINGS_HEADER_TABLE_SIZE bounds the table-size updates the encoder may send.
  void setMaxTableSize(std::size_t n) { max_ = n; }

 private:
  bool lookup(std::size_t index, Header& h) const;
  void add(const Header& h);
  std::deque<Header> dyn_;
  std::size_t size_ = 0, max_, limit_;
};

bool huffmanDecode(const std::uint8_t* d, std::size_t n, std::string& out);

}  // namespace aperture
