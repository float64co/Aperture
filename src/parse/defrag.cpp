// (C) Float64 2016 MIT license

// See defrag.hpp.

#include "parse/defrag.hpp"

#include <algorithm>

#include "parse/format.hpp"

namespace aperture {

using fmt::be16;

std::size_t Defragmenter::add(const std::uint8_t* d, std::size_t n, double now, std::vector<std::uint8_t>& whole) {
  // Step over Ethernet and any VLAN tags.
  if (n < 14) return 0;
  std::size_t ip = 14;
  unsigned type = be16(d + 12);
  while ((type == 0x8100 || type == 0x88a8 || type == 0x9100) && ip + 4 <= n && ip < 30) {
    type = be16(d + ip + 2);
    ip += 4;
  }

  // Find this fragment's offset, "more fragments" flag and data.
  std::size_t off = 0, begin = 0, end = 0, nextAt = 0, headLen = 0;
  bool more = false;
  std::uint8_t next = 0;
  std::string key;
  if (type == 0x0800) {
    if (ip + 20 > n) return 0;
    const std::size_t ihl = (d[ip] & 0x0f) * 4u, total = be16(d + ip + 2);
    const unsigned field = be16(d + ip + 6);
    if (!(field & 0x3fff) || ihl < 20 || total < ihl || ip + total > n) return 0;  // whole, or cut off by the capture
    off = (field & 0x1fff) * 8u;
    more = field & 0x2000;
    begin = ip + ihl;
    end = ip + total;
    headLen = begin;
    key.assign(reinterpret_cast<const char*>(d + ip + 12), 8);  // addresses
    key.append(reinterpret_cast<const char*>(d + ip + 4), 2);   // identification
    key += static_cast<char>(d[ip + 9]);                        // protocol
  } else if (type == 0x86dd) {
    if (ip + 40 > n) return 0;
    const std::size_t stop = ip + 40 + be16(d + ip + 4);
    if (stop > n) return 0;
    std::size_t at = ip + 40;
    nextAt = ip + 6;
    unsigned nh = d[nextAt];
    // Headers before the fragment header: hop-by-hop, routing, destination options.
    for (int i = 0; i < 8 && (nh == 0 || nh == 43 || nh == 60); ++i) {
      if (at + 2 > stop) return 0;
      nextAt = at;
      nh = d[at];
      at += (d[at + 1] + 1u) * 8u;
    }
    if (nh != 44 || at + 8 > stop) return 0;
    const unsigned field = be16(d + at + 2);
    off = field & 0xfff8u;
    more = field & 1;
    next = d[at];
    begin = at + 8;
    end = stop;
    headLen = at;  // the fragment header itself is left out of the rebuilt frame
    key.assign(reinterpret_cast<const char*>(d + ip + 8), 32);  // addresses
    key.append(reinterpret_cast<const char*>(d + at + 4), 4);   // identification
  } else {
    return 0;
  }
  if (off + (end - begin) > kMaxPayload) return 0;

  // Forget datagrams that never completed, then make room if still needed.
  for (auto it = parts_.begin(); it != parts_.end();)
    it = now - it->second.first > kTimeout ? parts_.erase(it) : std::next(it);
  if (parts_.size() >= kMaxDatagrams && !parts_.count(key)) {
    auto oldest = std::min_element(parts_.begin(), parts_.end(), [](const auto& a, const auto& b) { return a.second.first < b.second.first; });
    parts_.erase(oldest);
  }

  auto inserted = parts_.emplace(key, Datagram());
  Datagram& g = inserted.first->second;
  if (inserted.second) g.first = now;
  if (++g.pieces > kMaxPieces) {
    parts_.erase(inserted.first);
    return 0;
  }
  g.data.emplace(off, std::vector<std::uint8_t>(d + begin, d + end));
  if (!more) g.total = off + (end - begin);
  if (off == 0) {
    g.head.assign(d, d + headLen);
    g.ipAt = ip;
    g.nextAt = nextAt;
    g.next = next;
  }
  if (!g.total || g.head.empty()) return 0;

  // Complete only if the pieces cover every byte up to the total.
  std::vector<std::uint8_t> payload;
  for (auto& piece : g.data) {
    if (piece.first > payload.size()) return 0;  // a hole
    const std::size_t skip = payload.size() - piece.first;
    if (skip < piece.second.size())
      payload.insert(payload.end(), piece.second.begin() + static_cast<std::ptrdiff_t>(skip), piece.second.end());
  }
  if (payload.size() < g.total) return 0;
  payload.resize(g.total);

  // Rebuild: the first fragment's headers with the fragmentation taken out.
  whole = g.head;
  std::size_t length;
  if ((whole[g.ipAt] >> 4) == 4) {
    length = whole.size() - g.ipAt + payload.size();
    whole[g.ipAt + 6] &= 0x40;  // keep only "don't fragment"
    whole[g.ipAt + 7] = 0;
  } else {
    length = whole.size() - g.ipAt - 40 + payload.size();
    whole[g.nextAt] = g.next;
  }
  const std::size_t count = g.pieces;
  const std::size_t field = g.ipAt + ((whole[g.ipAt] >> 4) == 4 ? 2 : 4);
  parts_.erase(inserted.first);
  if (length > kMaxPayload) return 0;
  whole[field] = static_cast<std::uint8_t>(length >> 8);
  whole[field + 1] = static_cast<std::uint8_t>(length);
  whole.insert(whole.end(), payload.begin(), payload.end());
  return count;
}

}  // namespace aperture
