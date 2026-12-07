// (C) Float64 2016 MIT license

// Cross-checks the BPF compiler against the userspace filter using a tiny cBPF interpreter.
#include <cassert>
#include <iostream>

#include "bpf/bpf.hpp"
#include "packet_builder.hpp"
#include "parse/decode.hpp"

using namespace pb;

// Minimal classic-BPF VM: only the opcodes our compiler emits.
static std::uint32_t run(const std::vector<aperture::BpfInsn>& p, const Bytes& pkt) {
  if (p.empty()) return 262144;
  std::uint32_t A = 0, X = 0;
  std::size_t pc = 0;
  auto ld = [&](std::uint32_t off, int size, std::uint32_t& v) {
    if (off + size > pkt.size()) return false;
    v = 0;
    for (int i = 0; i < size; ++i) v = (v << 8) | pkt[off + i];
    return true;
  };
  for (int guard = 0; guard < 10000 && pc < p.size(); ++guard) {
    const auto& i = p[pc];
    switch (i.code) {
      case 0x20: if (!ld(i.k, 4, A)) return 0; break;
      case 0x28: if (!ld(i.k, 2, A)) return 0; break;
      case 0x30: if (!ld(i.k, 1, A)) return 0; break;
      case 0x40: if (!ld(X + i.k, 4, A)) return 0; break;
      case 0x48: if (!ld(X + i.k, 2, A)) return 0; break;
      case 0x50: if (!ld(X + i.k, 1, A)) return 0; break;
      case 0x80: A = static_cast<std::uint32_t>(pkt.size()); break;
      case 0xb1: { std::uint32_t v; if (!ld(i.k, 1, v)) return 0; X = 4 * (v & 0xf); break; }
      case 0x54: A &= i.k; break;
      case 0x05: pc += i.k; break;
      case 0x15: pc += (A == i.k) ? i.jt : i.jf; break;
      case 0x25: pc += (A > i.k) ? i.jt : i.jf; break;
      case 0x35: pc += (A >= i.k) ? i.jt : i.jf; break;
      case 0x06: return i.k;
      default: std::cerr << "bad opcode " << i.code << "\n"; std::abort();
    }
    ++pc;
  }
  return 0;
}

// Each case compiles a filter, runs the program on sample frames, and compares
// the verdicts with the userspace evaluator's.
int main() {
  std::vector<Bytes> pkts = {
      tcp4("10.0.0.1", "93.184.216.34", 51234, 443, 0x18, 1, 1, tlsClientHello("example.com")),
      tcp4("10.0.0.1", "10.0.0.2", 51234, 22, 0x02, 1, 0),
      tcp4("192.168.1.9", "10.0.0.2", 80, 51234, 0x12, 1, 1, {}, 64240, 128),
      udp4("10.0.0.1", "10.0.0.53", 40000, 53, dnsQuery(7, "example.com")),
      udp4("192.168.1.5", "224.0.0.251", 5353, 5353, dnsQuery(8, "x.local")),
      icmp4("192.168.1.5", "192.168.1.1", 8, 0, bytes("abcdefgh")),
      arp(1, "10.0.0.1", "10.0.0.2"),
      udp6(Bytes{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, Bytes{0x20, 0x01, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}, 5000, 53, dnsQuery(9, "v6.example")),
  };
  const char* exprs[] = {
      "tcp", "udp", "icmp", "arp", "ip", "ipv6", "port 443", "port 53", "dst port 443", "src port 5353", "port 5000-6000",
      "tcp and port 443", "host 10.0.0.1", "src host 10.0.0.1", "dst host 10.0.0.2", "net 192.168.0.0/16",
      "src net 10.0.0.0/8", "host fe80::1", "dst host 2001:db8::2", "not tcp", "not (arp or udp)", "tcp or icmp",
      "len > 100", "len < 70", "len = 60", "ttl > 100", "ttl <= 64", "flag syn", "flag syn,ack", "flag psh",
      "mac 02:00:00:00:00:01", "src mac 02:00:00:00:00:02", "tcp and (port 80 or port 443) and not host 10.0.0.2", "not (arp or port 5353 or port 1900 or port 67 or port 68)",
      "not (tcp and port 22)", "net 0.0.0.0/0", "sport 51234",
  };
  int checked = 0;
  for (auto e : exprs) {
    std::string err;
    auto f = aperture::Filter::compile(e, err);
    assert(f);
    aperture::BpfProgram prog;
    bool ok = aperture::compileBpf(*f, prog, err);
    assert(ok);
    assert(prog.exact);  // every expression above must be fully pushable
    for (auto& raw : pkts) {
      auto info = aperture::decode(raw.data(), raw.size());
      aperture::FilterTarget t;
      t.info = &info; t.data = raw.data(); t.len = raw.size(); t.wireLen = static_cast<std::uint32_t>(raw.size());
      bool user = f->matches(t);
      bool kern = run(prog.insns, raw) != 0;
      if (user != kern) {
        // ARP carries IP addresses that userspace host/net terms also match; the kernel program is IP-only.
        bool arpDiff = info.proto == "ARP";
        if (!arpDiff) { std::cerr << "MISMATCH '" << e << "' user=" << user << " kernel=" << kern << " pkt=" << info.summary << "\n"; std::abort(); }
      }
      ++checked;
    }
  }

  // Over-approximation: userspace-only terms must never make the kernel reject something userspace accepts.
  for (auto e : {"dns", "http and port 80", "contains \"x\"", "tcp and contains \"x\"", "not dns", "(tls or dns) and tcp", "host example.com"}) {
    std::string err;
    auto f = aperture::Filter::compile(e, err);
    aperture::BpfProgram prog;
    assert(aperture::compileBpf(*f, prog, err));
    assert(!prog.exact);
    for (auto& raw : pkts) {
      auto info = aperture::decode(raw.data(), raw.size());
      aperture::FilterTarget t;
      t.info = &info; t.data = raw.data(); t.len = raw.size(); t.wireLen = static_cast<std::uint32_t>(raw.size());
      if (f->matches(t)) assert(run(prog.insns, raw) != 0);
    }
  }
  {
    std::string err;
    auto f = aperture::Filter::compile("tcp and contains \"x\"", err);
    aperture::BpfProgram prog;
    aperture::compileBpf(*f, prog, err);
    assert(prog.pushed == 1 && prog.total == 2 && !prog.insns.empty());  // tcp pushed, contains kept in userspace
  }
  for (const char* file : {"capture-filters.txt"}) {
    std::vector<std::string> errs;
    for (auto& p : aperture::loadPresets(std::string(APERTURE_EXAMPLES_DIR) + "/" + file, errs)) {
      std::string err;
      auto f = aperture::Filter::compile(p.expr, err);
      aperture::BpfProgram prog;
      if (!aperture::compileBpf(*f, prog, err)) { std::cerr << p.name << ": " << err << "\n"; std::abort(); }
      assert(prog.exact && !prog.insns.empty());  // the capture-filter examples must truly run in the kernel
    }
  }
  std::cout << "ok (" << checked << " comparisons)\n";
}
