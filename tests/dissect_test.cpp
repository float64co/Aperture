// (C) Float64 2016 MIT license

// One sample per protocol, messages split across TCP segments, and field
// filters. Run with an argument to also write the samples to that pcap file,
// which seeds the fuzzer (tests/fixtures/protocols.pcap).
#include <cassert>
#include <iostream>

#include "dissect/messages.hpp"
#include "filter/filter.hpp"
#include "io/pcap_io.hpp"
#include "packet_builder.hpp"
#include "parse/decode.hpp"

using namespace aperture;
using pb::Bytes;

static std::vector<Bytes> samples;

static Bytes join(std::initializer_list<Bytes> parts) {
  Bytes out;
  for (auto& p : parts) pb::append(out, p);
  return out;
}
static Bytes str(const std::string& s) { return pb::bytes(s); }
static Bytes nul(const std::string& s) { Bytes b = pb::bytes(s); b.push_back(0); return b; }
// tlv builds a BER element with a short length.
static Bytes tlv(std::uint8_t tag, const Bytes& v) { Bytes b = {tag, static_cast<std::uint8_t>(v.size())}; pb::append(b, v); return b; }

static bool matches(const PacketInfo& i, const Bytes& f, const std::string& expr) {
  std::string err;
  auto filter = Filter::compile(expr, err);
  if (!filter) { std::cerr << expr << ": " << err << "\n"; std::abort(); }
  FilterTarget t;
  t.info = &i; t.data = f.data(); t.len = f.size();
  return filter->matches(t);
}

// expect decodes a frame and checks the protocol and each filter.
static PacketInfo expect(const Bytes& f, const std::string& proto, std::initializer_list<const char*> filters) {
  samples.push_back(f);
  const PacketInfo i = decode(f.data(), f.size());
  if (i.proto != proto) { std::cerr << "wanted " << proto << ", got " << i.proto << " (" << i.summary << ")\n"; std::abort(); }
  for (const char* e : filters)
    if (!matches(i, f, e)) {
      std::cerr << proto << ": no match for " << e << "\n";
      for (auto& x : i.fields) std::cerr << "  " << x.name << " = " << x.value << "\n";
      std::abort();
    }
  return i;
}

static Bytes toServer(unsigned port, const Bytes& data, std::uint32_t seq = 1) { return pb::tcp4("10.0.0.1", "10.0.0.2", 40000, port, 0x18, seq, 1, data); }
static Bytes fromServer(unsigned port, const Bytes& data) { return pb::tcp4("10.0.0.2", "10.0.0.1", port, 40000, 0x18, 1, 1, data); }
static Bytes udp(unsigned port, const Bytes& data) { return pb::udp4("10.0.0.1", "10.0.0.2", 40000, port, data); }

int main(int argc, char** argv) {
  // SNMP v2c get of sysDescr
  const Bytes oid = tlv(0x06, {0x2b, 6, 1, 2, 1, 1, 1, 0});
  const Bytes snmp = tlv(0x30, join({tlv(2, {1}), tlv(4, str("public")),
                                     tlv(0xa0, join({tlv(2, {1}), tlv(2, {0}), tlv(2, {0}), tlv(0x30, tlv(0x30, join({oid, tlv(5, {})})))}))}));
  assert(expect(udp(161, snmp), "SNMP", {"snmp", "snmp.community == public", "snmp.oid == 1.3.6.1.2.1.1.1.0", "snmp.pdu == get-request"}).credentials.size() == 1);

  // LDAP simple bind
  const Bytes bind = tlv(0x30, join({tlv(2, {1}), tlv(0x60, join({tlv(2, {3}), tlv(4, str("cn=admin")), tlv(0x80, str("hunter2"))}))}));
  assert(expect(toServer(389, bind), "LDAP", {"ldap.op == bindRequest", "ldap.dn contains admin"}).credentials.size() == 1);

  // Kerberos AS-REQ over UDP
  const Bytes cname = tlv(0x30, join({tlv(0xa0, tlv(2, {1})), tlv(0xa1, tlv(0x30, tlv(0x1b, str("alice"))))}));
  const Bytes body = tlv(0x30, join({tlv(0xa1, cname), tlv(0xa2, tlv(0x1b, str("EXAMPLE.COM")))}));
  const Bytes asreq = tlv(0x6a, tlv(0x30, join({tlv(0xa1, tlv(2, {5})), tlv(0xa2, tlv(2, {10})), tlv(0xa4, body)})));
  expect(udp(88, asreq), "KRB5", {"kerberos", "kerberos.cname == alice", "kerberos.realm == example.com", "kerberos.type == AS-REQ"});

  // STUN binding response with XOR-MAPPED-ADDRESS
  const Bytes stun = {0x01, 0x01, 0, 12, 0x21, 0x12, 0xa4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
                      0, 0x20, 0, 8, 0, 1, 0x11, 0x03, 0x2b, 0x12, 0xa4, 0x43};
  expect(udp(3478, stun), "STUN", {"stun.mapped contains 10.0.0.1"});

  expect(udp(5060, str("INVITE sip:bob@example.com SIP/2.0\r\nFrom: <sip:alice@example.com>\r\nTo: <sip:bob@example.com>\r\nCall-ID: 77\r\n\r\n")),
         "SIP", {"sip", "sip.method == invite", "sip.from contains alice"});

  const Bytes rdp = join({{3, 0, 0, 43, 38, 0xe0, 0, 0, 0, 0, 0}, str("Cookie: mstshash=bob\r\n"), {1, 0, 8, 0, 3, 0, 0, 0}});
  expect(toServer(3389, rdp), "RDP", {"rdp.user == bob", "rdp.security contains credssp"});

  Bytes startup;
  const Bytes params = join({nul("user"), nul("app"), nul("database"), nul("shop"), {0}});
  pb::put32(startup, static_cast<std::uint32_t>(8 + params.size()));
  pb::put32(startup, 196608);
  pb::append(startup, params);
  expect(toServer(5432, startup), "PGSQL", {"pgsql.user == app", "pgsql.database == shop"});
  const Bytes query = nul("SELECT * FROM users");
  Bytes q = {'Q'};
  pb::put32(q, static_cast<std::uint32_t>(4 + query.size()));
  pb::append(q, query);
  expect(toServer(5432, q), "PGSQL", {"pgsql.query contains users"});

  const Bytes sql = str("SELECT 1");
  expect(toServer(3306, join({{9, 0, 0, 0, 3}, sql})), "MySQL", {"mysql.query contains select"});
  expect(fromServer(3306, join({{12, 0, 0, 0, 10}, nul("8.0.36"), {1, 0, 0, 0}})), "MySQL", {"mysql.version == 8.0.36"});

  assert(expect(toServer(6379, str("*2\r\n$4\r\nAUTH\r\n$6\r\nsecret\r\n")), "Redis", {"redis.command == auth"}).credentials.size() == 1);
  expect(toServer(6379, str("*2\r\n$3\r\nGET\r\n$7\r\nsession\r\n")), "Redis", {"redis.key == session"});

  const Bytes lldp = {0x02, 7, 4, 2, 0, 0, 0, 0, 9, 0x04, 4, 5, 'g', 'e', '1', 0x0a, 4, 's', 'w', '0', '1', 0, 0};
  expect(pb::eth(0x88cc, lldp), "LLDP", {"lldp", "lldp.system == sw01", "lldp.port == ge1"});
  const Bytes cdp = join({{0xaa, 0xaa, 3, 0, 0, 0x0c, 0x20, 0, 2, 180, 0, 0}, {0, 1, 0, 8}, str("rtr1"), {0, 3, 0, 7}, str("Gi0")});
  expect(pb::eth(static_cast<unsigned>(cdp.size()), cdp), "CDP", {"cdp.device == rtr1", "cdp.port == gi0"});

  // ICMP port unreachable, quoting the datagram that caused it
  Bytes quoted = udp(53, str("x"));
  quoted.erase(quoted.begin(), quoted.begin() + 14);
  expect(pb::icmp4("10.0.0.2", "10.0.0.1", 3, 3, quoted), "ICMP", {"icmp.type == 3", "icmp.orig_dport == 53", "icmp.orig_dst == 10.0.0.2"});

  // DNS over TCP, with an authority record
  const Bytes dnsq = pb::dnsQuery(5, "example.org");
  Bytes framed;
  pb::put16(framed, static_cast<unsigned>(dnsq.size()));
  pb::append(framed, dnsq);
  expect(toServer(53, framed), "DNS", {"dns.qname == example.org", "dns.qtype == a"});

  // Comparisons
  const Bytes notFound = fromServer(80, str("HTTP/1.1 404 Not Found\r\nServer: nginx\r\nContent-Length: 0\r\n\r\n"));
  const PacketInfo i404 = expect(notFound, "HTTP", {"http.status >= 400", "http.status == 404", "http.status != 200", "http.server contains ngin",
                                                    "http.status", "not dns.qname", "http.status < 500 and http.status > 400"});
  assert(!matches(i404, notFound, "http.status != 404"));
  assert(!matches(i404, notFound, "http.method != get"));  // absent: != does not match
  std::string err;
  assert(!Filter::compile("http.statsu == 1", err) && err.find("unknown field") != std::string::npos);
  assert(!Filter::compile("http.status > abc", err));
  assert(!Filter::compile("http.status ==", err));

  // A request split into three segments is dissected when the last arrives.
  const std::string request = "POST /login HTTP/1.1\r\nHost: shop.example\r\nContent-Length: 31\r\n\r\nusername=alice&password=hunter2";
  dissect::MessageAssembler assembler;
  std::uint32_t seq = 1000;
  std::size_t from = 0, pieces = 0;
  PacketInfo last;
  for (std::size_t size : {std::size_t(30), std::size_t(40), request.size() - 70}) {
    const Bytes f = toServer(80, str(request.substr(from, size)), seq);
    samples.push_back(f);
    PacketInfo i = decode(f.data(), f.size());
    pieces = assembler.add(f.data(), f.size(), 0, i);
    last = i;
    from += size;
    seq += static_cast<std::uint32_t>(size);
  }
  assert(pieces == 3);
  assert(last.proto == "HTTP" && last.credentials.size() == 1);
  assert(matches(last, notFound, "http.host == shop.example and http.method == post"));

  // A gap abandons the message; two messages sharing a segment both finish.
  {
    dissect::MessageAssembler a;
    auto feed = [&](const std::string& data, std::uint32_t at) {
      const Bytes f = toServer(6379, str(data), at);
      PacketInfo i = decode(f.data(), f.size());
      return a.add(f.data(), f.size(), 0, i);
    };
    assert(feed("*2\r\n$3\r\nGET\r\n", 1) == 0);
    assert(feed("$1\r\nk\r\n", 100) == 0);  // gap
    assert(feed("*2\r\n$3\r\nGET\r\n", 200) == 0);
    assert(feed("$1\r\nk\r\n*1\r\n$4\r\n", 213) == 2);
    assert(feed("PING\r\n", 228) == 2);
  }

  if (argc > 1) {
    PcapWriter w;
    const bool opened = w.open(argv[1], err);
    assert(opened);
    long long n = 0;
    for (const Bytes& f : samples) {
      RawPacket r;
      r.data = f;
      r.wireLen = static_cast<std::uint32_t>(f.size());
      r.ts = std::chrono::system_clock::time_point{} + std::chrono::seconds(1700000000 + n++);
      w.write(r);
    }
  }
  std::cout << "dissect_test ok (" << samples.size() << " samples)\n";
}
