// (C) Float64 2016 MIT license
#pragma once
// The shared representation of one direction of a conversation.

#include <algorithm>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace aperture {

// One direction of a stream as a single byte string, with a map from byte offset to the packet that carried it.
struct DirData {
  std::string data;
  std::vector<std::pair<std::size_t, std::uint64_t>> marks;  // (offset where a segment starts, packet number)
  std::vector<std::size_t> gaps;                             // offsets where bytes are missing
  std::uint64_t packetAt(std::size_t offset) const {
    auto it = std::upper_bound(marks.begin(), marks.end(), offset, [](std::size_t o, const auto& m) { return o < m.first; });
    return it == marks.begin() ? 0 : std::prev(it)->second;
  }
  std::size_t firstGap() const { return gaps.empty() ? std::string::npos : gaps.front(); }
  // Bytes that can be trusted (everything before the first hole).
  std::size_t usable() const { return std::min(data.size(), firstGap()); }
};

}  // namespace aperture
