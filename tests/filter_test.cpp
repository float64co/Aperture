// (C) Float64 2016 MIT license

// Tests for the filter language: what matches, what is rejected, and that the
// shipped preset files all compile.

#include <cassert>
#include <iostream>

#include "filter/filter.hpp"
#include "packet_builder.hpp"
#include "parse/decode.hpp"

using namespace pb;

// P is a decoded sample packet that filters can be tried against.
struct P {
  Bytes raw;
  aperture::PacketInfo info;
  explicit P(Bytes b) : raw(std::move(b)), info(aperture::decode(raw.data(), raw.size())) {}
  bool match(const std::string& expr, std::uint32_t flow = 0, bool marked = false) const {
    std::string err;
    auto f = aperture::Filter::compile(expr, err);
    if (!f) { std::cerr << "compile failed: " << expr << " -> " << err << "\n"; std::abort(); }
    aperture::FilterTarget t;
    t.info = &info; t.data = raw.data(); t.len = raw.size(); t.wireLen = static_cast<std::uint32_t>(raw.size());
    t.flowId = flow; t.marked = marked;
    t.nameOf = [](const std::string& ip) { return ip == "93.184.216.34" ? std::string("www.example.com") : std::string(); };
    return f->matches(t);
  }
};

// bad reports whether an expression is rejected with a message.
static bool bad(const std::string& expr) {
  std::string err;
  bool failed = !aperture::Filter::compile(expr, err);
  if (failed) assert(!err.empty());
  return failed;
}

int main() {
  P https(tcp4("10.0.0.1", "93.184.216.34", 51234, 443, 0x18, 1, 1, tlsClientHello("example.com")));
  P syn(tcp4("10.0.0.1", "10.0.0.2", 51234, 22, 0x02, 1, 0));
  P dns(udp4("10.0.0.1", "10.0.0.53", 40000, 53, dnsQuery(7, "example.com")));
  P arp1(arp(1, "10.0.0.1", "10.0.0.2"));
  P ping(icmp4("192.168.1.5", "192.168.1.1", 8, 0, bytes("abcdefgh")));

  // protocols
  assert(https.match("tcp") && https.match("tls") && https.match("ip") && !https.match("udp") && !https.match("ipv6"));
  assert(dns.match("dns") && dns.match("udp") && !dns.match("tcp"));
  assert(arp1.match("arp") && !arp1.match("ip"));
  assert(ping.match("icmp") && ping.match("icmp and contains \"echo request\""));
  // ports
  assert(https.match("port 443") && https.match("dport 443") && !https.match("sport 443"));
  assert(https.match("dst port 443") && https.match("src port 51234") && https.match("port 50000-52000"));
  assert(!dns.match("tcp and port 53") && dns.match("udp and port 53"));
  // hosts and nets
  assert(https.match("host 10.0.0.1") && https.match("src host 10.0.0.1") && !https.match("dst host 10.0.0.1"));
  assert(https.match("host www.example.com") && https.match("host example.com") && !https.match("host notexample.com"));
  assert(https.match("net 10.0.0.0/8") && !https.match("dst net 10.0.0.0/8") && ping.match("net 192.168.0.0/16"));
  assert(https.match("src mac 02:00:00:00:00:01") && https.match("dst mac 02:00:00:00:00:02") && !https.match("src mac 02:00:00:00:00:02"));
  // flags, size, ttl
  assert(syn.match("flag syn") && !syn.match("flag ack") && syn.match("flag syn and not flag ack"));
  assert(https.match("flag psh,ack") && !https.match("flag syn,ack"));
  assert(https.match("len > 100") && !https.match("len < 100") && syn.match("len = 60") && syn.match("len <= 60"));
  assert(syn.match("ttl = 64") && syn.match("ttl>=64") && !syn.match("ttl < 64"));
  // text
  assert(https.match("name example.com") && https.match("contains \"Hello\"") && !https.match("contains zzz"));
  assert(syn.match("flow 5", 5) && !syn.match("flow 5", 6) && syn.match("marked", 0, true) && !syn.match("marked"));
  // boolean structure and operators
  assert(https.match("(tls or dns) and not arp") && https.match("tcp && port 443") && https.match("!udp"));
  assert(https.match("udp or tcp") && !https.match("udp or arp") && https.match("not (udp or arp)"));
  assert(https.match("") && https.match("   ") && https.match("true"));
  assert(https.match("TCP AND PORT 443"));  // case-insensitive keywords

  // errors must not crash and must say something
  for (auto e : {"tcp and", "port", "port 99999", "port 10-5", "foo", "(tcp", "tcp)", "len >", "len > abc", "src", "src foo",
                 "net 1.2.3.4/40", "net 300.1.1.1", "flag nope", "mac zz", "contains", "\"unterminated", "tcp &", "tcp tcp",
                 "or tcp", "not", "()", "host", "flow x", "len <> 5"})
    assert(bad(e));

  // every shipped example must compile
  for (const char* file : {"filters.txt", "capture-filters.txt"}) {
    std::vector<std::string> errs;
    auto ps = aperture::loadPresets(std::string(APERTURE_EXAMPLES_DIR) + "/" + file, errs);
    for (auto& e : errs) std::cerr << e << "\n";
    assert(errs.empty() && ps.size() > 10);
  }
  // Hostile input must be refused, not loop forever or overflow the stack.
  for (const std::string& bad : {std::string("tcp\0", 4), std::string(100000, '(') + "tcp", std::string(100000, '!') + " tcp"}) {
    std::string err;
    assert(!aperture::Filter::compile(bad, err) && !err.empty());
  }
  std::cout << "ok\n";
}
