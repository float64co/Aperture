// (C) Float64 2016 MIT license

// parseHeaders() and decode() read the same headers separately. Over ordinary,
// tagged, fragmented and badly damaged frames they must agree.
#include <cassert>
#include <iostream>
#include <random>

#include "dump/headers.hpp"
#include "parse/decode.hpp"
#include "parse/format.hpp"
#include "sample_traffic.hpp"

using namespace aperture;

static std::string address(const Headers& h, const std::uint8_t* a) { return h.v6 ? fmt::fmtV6(a) : fmt::fmtV4(a); }

static void check(const pb::Bytes& f) {
  const PacketInfo p = decode(f.data(), f.size(), 0, false);
  const Headers h = parseHeaders(f.data(), f.size());
  assert(h.ipProto == p.ipProto);
  assert(h.ttl == p.ttl);
  assert(h.v6 == p.v6);
  assert(h.fragment == p.fragment);
  assert(h.hasPorts == p.hasPorts);
  assert(h.sport == p.sport && h.dport == p.dport);
  assert(h.tcpFlags == p.tcpFlags && h.window == p.tcpWin);
  assert(h.seq == p.tcpSeq && h.ack == p.tcpAck);
  assert(h.icmpType == p.icmpType);
  assert(h.payloadOff == p.payloadOff);
  if (h.src) assert(address(h, h.src) == p.src && address(h, h.dst) == p.dst);
  assert((h.arp != nullptr) == (p.proto == "ARP" && p.summary != "truncated ARP"));
}

int main() {
  std::vector<pb::Bytes> pool;
  for (auto& f : sample::traffic()) pool.push_back(f.data);
  const std::size_t plain = pool.size();
  for (std::size_t i = 0; i < plain; ++i) {  // VLAN-tagged copies
    pb::Bytes t = pool[i];
    const std::uint8_t tag[] = {0x81, 0x00, 0x00, 0x05};
    t.insert(t.begin() + 12, tag, tag + 4);
    pool.push_back(t);
  }
  const pb::Bytes a(16, 1), b(16, 2);
  const pb::Bytes v6 = pb::udp6(a, b, 5000, 53, pb::dnsQuery(1, "x.example"));
  pool.push_back(v6);
  for (unsigned kind : {0u, 43u, 44u, 51u, 60u}) {  // IPv6 extension headers
    pb::Bytes t = v6;
    const pb::Bytes ext = {17, 0, 0, static_cast<std::uint8_t>(kind == 44 ? 1 : 0), 0, 0, 0, 9};
    t[20] = static_cast<std::uint8_t>(kind);
    t.insert(t.begin() + 54, ext.begin(), ext.end());
    pool.push_back(t);
  }

  std::mt19937 rng(7);
  for (auto& f : pool) check(f);
  for (int i = 0; i < 300000; ++i) {
    pb::Bytes f = pool[rng() % pool.size()];
    for (unsigned k = rng() % 5; k && f.size() > 13; --k) {
      const std::size_t at = 12 + rng() % std::min<std::size_t>(f.size() - 12, 70);
      f[at] = static_cast<std::uint8_t>(rng() % 3 ? rng() : f[at] ^ (1u << (rng() % 8)));
    }
    if (rng() % 4 == 0) f.resize(rng() % (f.size() + 1));
    f.shrink_to_fit();  // so that a sanitizer sees any read past the end
    check(f);
  }
  std::cout << "headers_test ok\n";
}
