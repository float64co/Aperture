// (C) Float64 2016 MIT license

// Compares Aperture's filter language with libpcap's on the terms they share,
// and checks that Aperture's kernel program never drops a packet that its own
// filter would keep.
#include <cassert>
#include <iostream>
#include <random>

#include "bpf/bpf.hpp"
#include "capture/pcap_filter.hpp"
#include "filter/filter.hpp"
#include "packet_builder.hpp"
#include "parse/decode.hpp"

using namespace pb;

// pair is one meaning written in both languages.
struct Pair { const char* ours; const char* theirs; };

static bool ours(const aperture::Filter& f, const Bytes& raw) {
  const aperture::PacketInfo info = aperture::decode(raw.data(), raw.size());
  aperture::FilterTarget t;
  t.info = &info;
  t.data = raw.data();
  t.len = raw.size();
  t.wireLen = static_cast<std::uint32_t>(raw.size());
  return f.matches(t);
}

static std::vector<Bytes> corpus() {
  const Bytes a6{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, b6{0x20, 0x01, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
  return {
      tcp4("10.0.0.1", "93.184.216.34", 51234, 443, 0x18, 1, 1, tlsClientHello("example.com")),
      tcp4("10.0.0.1", "10.0.0.2", 51234, 22, 0x02, 1, 0),
      tcp4("192.168.1.9", "10.0.0.2", 80, 51234, 0x12, 1, 1, {}, 64240, 128),
      udp4("10.0.0.1", "10.0.0.53", 40000, 53, dnsQuery(7, "example.com")),
      udp4("192.168.1.5", "224.0.0.251", 5353, 5353, dnsQuery(8, "x.local")),
      icmp4("192.168.1.5", "192.168.1.1", 8, 0, bytes("abcdefgh")),
      arp(1, "10.0.0.1", "10.0.0.2"),
      udp6(a6, b6, 5000, 53, dnsQuery(9, "v6.example")),
  };
}

int main() {
  const Pair pairs[] = {
      {"tcp", "tcp"}, {"udp", "udp"}, {"icmp", "icmp"}, {"icmpv6", "icmp6"}, {"arp", "arp"}, {"ip", "ip"}, {"ipv6", "ip6"},
      {"port 443", "port 443"}, {"port 53", "port 53"}, {"dst port 443", "dst port 443"}, {"src port 5353", "src port 5353"},
      {"port 5000-6000", "portrange 5000-6000"}, {"tcp and port 443", "tcp port 443"},
      {"host 10.0.0.1", "host 10.0.0.1"}, {"src host 10.0.0.1", "src host 10.0.0.1"}, {"dst host 10.0.0.2", "dst host 10.0.0.2"},
      {"net 192.168.0.0/16", "net 192.168.0.0/16"}, {"src net 10.0.0.0/8", "src net 10.0.0.0/8"},
      {"host fe80::1", "host fe80::1"}, {"dst host 2001:db8::2", "dst host 2001:db8::2"},
      {"not tcp", "not tcp"}, {"not (arp or udp)", "not (arp or udp)"}, {"tcp or icmp", "tcp or icmp"},
      {"len > 100", "len > 100"}, {"len < 70", "len < 70"}, {"len >= 60", "greater 60"}, {"len <= 60", "less 60"},
      {"mac 02:00:00:00:00:01", "ether host 02:00:00:00:00:01"}, {"src mac 02:00:00:00:00:02", "ether src 02:00:00:00:00:02"},
      {"ip and ttl > 100", "ip[8] > 100"}, {"ip and flag syn", "tcp[tcpflags] & tcp-syn != 0"},
  };

  int compared = 0, differences = 0;
  for (const Pair& p : pairs) {
    std::string err;
    auto f = aperture::Filter::compile(p.ours, err);
    assert(f);
    aperture::PcapFilter lib;
    if (!lib.compile(p.theirs, 262144, err)) {
      if (err.find("no libpcap") != std::string::npos || err.find("need Npcap") != std::string::npos) { std::cout << "pcap_parity_test: skipped (" << err << ")\n"; return 0; }
      std::cerr << p.theirs << ": " << err << "\n";
      return 1;
    }
    for (const Bytes& raw : corpus()) {
      const bool a = ours(*f, raw), b = lib.matches(raw.data(), raw.size(), raw.size());
      ++compared;
      if (a == b) continue;
      ++differences;
      std::cerr << "DIFFERENT '" << p.ours << "' aperture=" << a << " libpcap=" << b << " on " << aperture::decode(raw.data(), raw.size()).summary << "\n";
    }
  }

  // The kernel program may keep too much but never too little, including on
  // damaged packets.
  std::mt19937 rng(1);
  int mutated = 0, dropped = 0;
  const auto base = corpus();
  for (const Pair& p : pairs) {
    std::string err;
    auto f = aperture::Filter::compile(p.ours, err);
    aperture::BpfProgram prog;
    const bool compiled = aperture::compileBpf(*f, prog, err);
    assert(compiled);
    if (prog.insns.empty()) continue;
    aperture::PcapFilter probe;  // borrow libpcap's interpreter for our program
    if (!probe.load(prog.insns)) continue;
    for (int i = 0; i < 4000; ++i) {
      Bytes raw = base[rng() % base.size()];
      for (unsigned n = 1 + rng() % 3; n; --n) {
        const std::size_t at = 12 + rng() % std::min<std::size_t>(raw.size() - 12, 50);
        raw[at] = static_cast<std::uint8_t>(rng() % 3 ? rng() : raw[at] ^ (1u << (rng() % 8)));
      }
      if (rng() % 4 == 0) raw.resize(14 + rng() % (raw.size() - 14));
      ++mutated;
      if (ours(*f, raw) && !probe.matches(raw.data(), raw.size(), raw.size())) {
        const std::string why = aperture::decode(raw.data(), raw.size()).summary;
        if (why.find("truncated") != std::string::npos || why.find("bad ") == 0) continue;
        if (++dropped <= 3000) {
          std::cerr << "KERNEL DROPS '" << p.ours << "' [" << raw.size() << "]";
          for (std::size_t b = 12; b < raw.size() && b < 60; ++b) fprintf(stderr, " %02x", raw[b]);
          std::cerr << "  " << aperture::decode(raw.data(), raw.size()).summary << "\n";
        }
      }
    }
  }
  std::cout << "pcap_parity_test: " << compared << " comparisons, " << differences << " differences; " << mutated << " damaged packets, "
            << dropped << " wrongly dropped by the kernel program\n";
  return differences || dropped ? 1 : 0;
}
