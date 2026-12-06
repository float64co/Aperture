#include "core/stream.hpp"

#include <algorithm>

namespace photon {
namespace {

struct Seg {
  std::int64_t seq;  // relative to the direction's base sequence number
  std::uint64_t no;  // packet it came from
  const std::uint8_t* data;
  std::size_t len;
};

}  // namespace

Stream followStream(const Store& store, std::uint32_t flowId) {
  Stream s;
  const Flow* f = store.flow(flowId);
  if (!f || f->ipProto != 6) return s;
  s.client = f->a + ":" + std::to_string(f->pa);
  s.server = f->b + ":" + std::to_string(f->pb);

  // 1. Collect every payload segment per direction, in capture order.
  std::vector<Seg> segs[2];
  bool haveBase[2] = {false, false};
  std::uint32_t base[2] = {0, 0};
  for (std::uint64_t no : f->packets) {
    const Captured* c = store.find(no);
    if (!c) continue;  // evicted
    const PacketInfo& i = c->info;
    if (i.ipProto != 6 || !i.hasPorts) continue;
    int d = (i.src == f->a && i.sport == f->pa) ? 0 : 1;
    if ((i.tcpFlags & 0x02) && !haveBase[d]) { haveBase[d] = true; base[d] = i.tcpSeq + 1; }  // SYN uses one number
    if (i.payloadLen == 0 || i.payloadOff + i.payloadLen > c->raw.data.size()) continue;
    if (!haveBase[d]) { haveBase[d] = true; base[d] = i.tcpSeq; }
    Seg g;
    g.seq = static_cast<std::int32_t>(i.tcpSeq - base[d]);
    g.no = no;
    g.data = c->raw.data.data() + i.payloadOff;
    g.len = i.payloadLen;
    segs[d].push_back(g);
  }

  // 2. Stitch each direction by sequence number: drops retransmissions, fills holes that
  //    were retransmitted out of order, and marks holes that never got filled.
  struct Run { int dir; std::uint64_t key; StreamChunk chunk; };
  std::vector<Run> runs;
  for (int d = 0; d < 2; ++d) {
    auto& v = segs[d];
    std::stable_sort(v.begin(), v.end(), [](const Seg& a, const Seg& b) { return a.seq < b.seq; });
    bool started = false;
    std::int64_t pos = 0;
    std::uint64_t key = 0;
    for (const Seg& g : v) {
      key = std::max(key, g.no);  // keep chunks of one direction in sequence order when interleaving
      if (!started) { started = true; pos = g.seq; }
      std::int64_t end = g.seq + static_cast<std::int64_t>(g.len);
      if (end <= pos) continue;  // pure duplicate
      Run r;
      r.dir = d;
      r.key = key;
      r.chunk.dir = d;
      r.chunk.firstPacket = g.no;
      if (g.seq > pos) {
        Run gap = r;
        gap.chunk.gap = true;
        gap.chunk.data = "[" + std::to_string(g.seq - pos) + " bytes missing]";
        s.missingBytes += static_cast<std::uint64_t>(g.seq - pos);
        runs.push_back(gap);
        pos = g.seq;
      }
      std::size_t skip = static_cast<std::size_t>(pos - g.seq);
      r.chunk.data.assign(reinterpret_cast<const char*>(g.data) + skip, g.len - skip);
      s.bytes[d] += g.len - skip;
      pos = end;
      runs.push_back(std::move(r));
    }
  }

  // 3. Interleave the two directions and merge neighbouring runs from the same side.
  std::stable_sort(runs.begin(), runs.end(), [](const Run& a, const Run& b) { return a.key < b.key; });
  for (auto& r : runs) {
    if (!s.chunks.empty() && !r.chunk.gap && !s.chunks.back().gap && s.chunks.back().dir == r.dir)
      s.chunks.back().data += r.chunk.data;
    else
      s.chunks.push_back(std::move(r.chunk));
  }
  return s;
}

}  // namespace photon
