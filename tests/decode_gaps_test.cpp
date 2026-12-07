// (C) Float64 2016 MIT license

// Tests for the harder decoding cases (extension headers, VLAN tags, fragments,
// non-Ethernet link types) and for the limits on remembered state.

#include <cassert>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <string>

#include "bpf/bpf.hpp"
#include "core/capped.hpp"
#include "core/store.hpp"
#include "io/pcap_io.hpp"
#include "packet_builder.hpp"
#include "parse/decode.hpp"
#include "parse/defrag.hpp"
#include "parse/linktype.hpp"

using namespace aperture;
using pb::Bytes;

// ip4Fragment cuts a piece out of the payload of an IPv4 frame.
static Bytes ip4Fragment(const Bytes& frame, std::size_t off, std::size_t len, bool more) {
  Bytes f(frame.begin(), frame.begin() + 34);
  f.insert(f.end(), frame.begin() + 34 + static_cast<std::ptrdiff_t>(off), frame.begin() + 34 + static_cast<std::ptrdiff_t>(off + len));
  const unsigned total = static_cast<unsigned>(20 + len), field = static_cast<unsigned>(off / 8) | (more ? 0x2000u : 0u);
  f[16] = static_cast<std::uint8_t>(total >> 8); f[17] = static_cast<std::uint8_t>(total);
  f[20] = static_cast<std::uint8_t>(field >> 8); f[21] = static_cast<std::uint8_t>(field);
  return f;
}

int main() {
  const Bytes src6 = pb::addr6("fe80:0:0:0:0:0:0:1"), dst6 = pb::addr6("fe80:0:0:0:0:0:0:2");

  // IPv6 with a hop-by-hop header before UDP.
  const Bytes plain6 = pb::udp6(src6, dst6, 5000, 53, pb::dnsQuery(1, "ext.example"));
  Bytes ext = plain6;
  const Bytes hop = {17, 0, 1, 4, 0, 0, 0, 0};
  ext.insert(ext.begin() + 54, hop.begin(), hop.end());
  ext[20] = 0;
  ext[19] = static_cast<std::uint8_t>(ext[19] + 8);
  PacketInfo p = decode(ext.data(), ext.size());
  assert(p.proto == "DNS" && p.dport == 53 && p.dnsName == "ext.example");

  // Two VLAN tags.
  const Bytes udp = pb::udp4("10.0.0.1", "10.0.0.2", 4000, 53, pb::dnsQuery(2, "vlan.example"));
  Bytes tagged = udp;
  const Bytes tags = {0x88, 0xa8, 0, 5, 0x81, 0, 0, 6};
  tagged.insert(tagged.begin() + 12, tags.begin(), tags.end());
  assert(decode(tagged.data(), tagged.size()).dnsName == "vlan.example");

  // IPv4 fragments, out of order.
  const Bytes big = pb::udp4("10.0.0.1", "10.0.0.2", 4000, 5000, Bytes(100, 'x'));
  const Bytes a = ip4Fragment(big, 0, 40, true), b = ip4Fragment(big, 40, 40, true), c = ip4Fragment(big, 80, big.size() - 34 - 80, false);
  PacketInfo first = decode(a.data(), a.size());
  assert(first.fragment && first.dport == 5000 && first.payloadLen == 0);
  Defragmenter d;
  Bytes whole;
  assert(d.add(c.data(), c.size(), 1.0, whole) == 0);
  assert(d.add(a.data(), a.size(), 1.1, whole) == 0);
  assert(d.add(b.data(), b.size(), 1.2, whole) == 3 && d.pending() == 0);
  PacketInfo w = decode(whole.data(), whole.size());
  assert(!w.fragment && w.dport == 5000 && w.payloadLen == 100);
  // An incomplete datagram expires.
  assert(d.add(a.data(), a.size(), 1.0, whole) == 0 && d.pending() == 1);
  const Bytes other = ip4Fragment(pb::udp4("10.0.0.9", "10.0.0.2", 1, 2, Bytes(100, 'y')), 0, 40, true);
  assert(d.add(other.data(), other.size(), 100.0, whole) == 0 && d.pending() == 1);

  // IPv6 fragments.
  const Bytes big6 = pb::udp6(src6, dst6, 6000, 7000, Bytes(64, 'z'));
  auto frag6 = [&](std::size_t off, std::size_t len, bool more) {
    Bytes f(big6.begin(), big6.begin() + 54);
    const unsigned field = static_cast<unsigned>(off) | (more ? 1u : 0u);
    const Bytes h = {17, 0, static_cast<std::uint8_t>(field >> 8), static_cast<std::uint8_t>(field), 0, 0, 0, 7};
    f.insert(f.end(), h.begin(), h.end());
    f.insert(f.end(), big6.begin() + 54 + static_cast<std::ptrdiff_t>(off), big6.begin() + 54 + static_cast<std::ptrdiff_t>(off + len));
    f[18] = 0;
    f[19] = static_cast<std::uint8_t>(8 + len);
    f[20] = 44;
    return f;
  };
  const Bytes x = frag6(0, 32, true), y = frag6(32, big6.size() - 54 - 32, false);
  assert(d.add(x.data(), x.size(), 200.0, whole) == 0);
  assert(d.add(y.data(), y.size(), 200.1, whole) == 2);
  assert(whole == big6);

  // Link types: raw IP and Linux cooked.
  for (unsigned link : {101u, 113u, 276u}) {
    Bytes raw(udp.begin() + 14, udp.end());
    if (link == 113) { Bytes h(16, 0); h[14] = 0x08; raw.insert(raw.begin(), h.begin(), h.end()); }
    if (link == 276) { Bytes h(20, 0); h[0] = 0x08; raw.insert(raw.begin(), h.begin(), h.end()); }
    std::uint32_t wire = static_cast<std::uint32_t>(raw.size());
    assert(toEthernet(link, raw, wire) && wire == udp.size() && decode(raw.data(), raw.size()).dnsName == "vlan.example");
  }
  // ...and through the file reader.
  {
    const std::string path = std::string(APERTURE_TMP_DIR) + "/rawip.pcap";
    std::ofstream f(path, std::ios::binary);
    auto le = [&](std::uint32_t v) { for (int i = 0; i < 4; ++i) f.put(static_cast<char>(v >> (8 * i))); };
    const std::size_t n = udp.size() - 14;
    le(0xa1b2c3d4); le(0x00040002); le(0); le(0); le(65535); le(101);
    le(1); le(0); le(static_cast<std::uint32_t>(n)); le(static_cast<std::uint32_t>(n));
    f.write(reinterpret_cast<const char*>(udp.data()) + 14, static_cast<std::streamsize>(n));
    f.close();
    PcapReader r;
    std::string err;
    RawPacket pkt;
    assert(r.open(path, err) && r.next(pkt) && pkt.data.size() == udp.size() && !r.next(pkt));
  }

  // The kernel program must let through what it cannot parse.
  {
    std::string err;
    auto flt = Filter::compile("port 9", err);
    BpfProgram prog;
    assert(compileBpf(*flt, prog, err) && !prog.insns.empty());
  }

  // Capped keeps the newest entries.
  Capped<int, int, 3> m;
  for (int i = 0; i < 100; ++i) m[i] = i;
  assert(m.size() == 3 && m.get(99) && !m.get(0));

  // A flow is forgotten with its last packet, so flows cannot outnumber packets.
  Store st(50);
  for (unsigned i = 0; i < 2000; ++i) {
    const Bytes f = pb::tcp4("10.1." + std::to_string(i / 250) + "." + std::to_string(i % 250 + 1), "10.0.0.2", 1000 + i, 80, 0x02, 1, 0, {});
    RawPacket raw;
    raw.data = f;
    raw.wireLen = static_cast<std::uint32_t>(f.size());
    st.add(std::move(raw), decode(f.data(), f.size()));
  }
  assert(st.packets().size() == 50 && st.flows().size() == 50 && !st.flow(1) && st.flow(2000));

  std::cout << "ok\n";
}
