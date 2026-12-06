#pragma once
// A scripted capture that exercises most of Photon: used by tools/mksample (examples/sample.pcap)
// and by the tests, so the shipped sample and the tests can never drift apart.
#include <string>
#include <utility>
#include <vector>

#include "packet_builder.hpp"

namespace sample {

using pb::Bytes;
using pb::bytes;
struct Frame { double t; Bytes data; };

inline std::vector<Frame> traffic() {
  std::vector<Frame> v;
  auto add = [&](double t, Bytes b) { v.push_back({t, std::move(b)}); };
  const std::string me = "192.168.1.10", gw = "192.168.1.1", web = "93.184.216.34";

  // ARP
  add(0.000, pb::arp(1, me, gw));
  add(0.001, pb::arp(2, gw, me));
  // DNS lookup: client -> gateway resolver
  add(0.100, pb::udp4(me, gw, 40001, 53, pb::dnsQuery(0x1111, "example.com")));
  add(0.121, pb::udp4(gw, me, 53, 40001, pb::dnsAnswerA(0x1111, "example.com", web)));

  // HTTPS connection with a TLS ClientHello (SNI example.com)
  auto hello = pb::tlsClientHello("example.com");
  std::uint32_t c = 1000, s = 5000;
  add(0.200, pb::tcp4(me, web, 50000, 443, 0x02, c, 0));
  add(0.222, pb::tcp4(web, me, 443, 50000, 0x12, s, c + 1, {}, 65535, 56));
  add(0.223, pb::tcp4(me, web, 50000, 443, 0x10, c + 1, s + 1));
  add(0.230, pb::tcp4(me, web, 50000, 443, 0x18, c + 1, s + 1, hello));
  add(0.252, pb::tcp4(web, me, 443, 50000, 0x10, s + 1, c + 1 + std::uint32_t(hello.size()), {}, 65535, 56));

  // Plain HTTP with basic-auth credentials, then packet loss: out-of-order data,
  // three duplicate ACKs, a retransmission, and finally a reset.
  c = 100; s = 900;
  add(0.400, pb::tcp4(me, web, 50001, 80, 0x02, c, 0));
  add(0.421, pb::tcp4(web, me, 80, 50001, 0x12, s, c + 1, {}, 65535, 56));
  add(0.422, pb::tcp4(me, web, 50001, 80, 0x10, c + 1, s + 1));
  Bytes get = bytes("GET /private/report.html?user=alice&password=hunter2 HTTP/1.1\r\nHost: example.com\r\n"
                    "User-Agent: photon-sample/1.0\r\nAuthorization: Basic YWxpY2U6aHVudGVyMg==\r\n\r\n");
  add(0.430, pb::tcp4(me, web, 50001, 80, 0x18, c + 1, s + 1, get));
  std::uint32_t cNext = c + 1 + std::uint32_t(get.size());
  add(0.451, pb::tcp4(web, me, 80, 50001, 0x10, s + 1, cNext, {}, 65535, 56));
  Bytes r1 = bytes("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: sample\r\nContent-Length: 113\r\n\r\n<html><body><h1>Quarterly report</h1>");
  Bytes r2 = bytes("<p>Revenue is up. Contact finance@example.com for details.</p>");
  Bytes r3 = bytes("</body></html>");
  std::uint32_t p1 = s + 1, p2 = p1 + std::uint32_t(r1.size()), p3 = p2 + std::uint32_t(r2.size());
  add(0.460, pb::tcp4(web, me, 80, 50001, 0x18, p1, cNext, r1, 65535, 56));
  add(0.4605, pb::tcp4(me, web, 50001, 80, 0x10, cNext, p2));  // normal ACK for r1
  // r2 is lost; r3 arrives out of order
  add(0.461, pb::tcp4(web, me, 80, 50001, 0x18, p3, cNext, r3, 65535, 56));
  for (int i = 0; i < 3; ++i) add(0.462 + 0.001 * i, pb::tcp4(me, web, 50001, 80, 0x10, cNext, p2));
  add(0.480, pb::tcp4(web, me, 80, 50001, 0x18, p2, cNext, r2, 65535, 56));  // retransmission fills the hole
  add(0.481, pb::tcp4(me, web, 50001, 80, 0x10, cNext, p3 + std::uint32_t(r3.size())));
  add(0.700, pb::tcp4(me, web, 50001, 80, 0x18, c + 1, s + 1, get));  // client retransmits the old GET
  add(0.710, pb::tcp4(me, web, 50001, 80, 0x14, cNext, p3 + std::uint32_t(r3.size())));  // RST/ACK

  // IRC session (captured midstream), including a server password and NickServ login
  const std::string irc = "10.1.1.5";
  c = 7000; s = 9000;
  Bytes i1 = bytes("PASS serverpass\r\nNICK alice\r\nUSER alice 0 * :Alice\r\nJOIN #photon\r\n");
  Bytes i2 = bytes(":irc.example.net 001 alice :Welcome to the network alice\r\n:irc.example.net 353 alice = #photon :alice bob\r\n");
  Bytes i3 = bytes(":bob!bob@host PRIVMSG #photon :hello alice, welcome\r\n");
  Bytes i4 = bytes("PRIVMSG NickServ :IDENTIFY s3cret\r\nPRIVMSG #photon :thanks bob\r\n");
  add(1.000, pb::tcp4(me, irc, 50002, 6667, 0x18, c, s, i1));
  add(1.020, pb::tcp4(irc, me, 6667, 50002, 0x18, s, c + std::uint32_t(i1.size()), i2));
  add(1.100, pb::tcp4(irc, me, 6667, 50002, 0x18, s + std::uint32_t(i2.size()), c + std::uint32_t(i1.size()), i3));
  add(1.200, pb::tcp4(me, irc, 50002, 6667, 0x18, c + std::uint32_t(i1.size()), s + std::uint32_t(i2.size() + i3.size()), i4));

  // FTP login
  const std::string ftp = "10.1.1.6";
  add(1.500, pb::tcp4(ftp, me, 21, 50003, 0x18, 300, 400, bytes("220 FTP server ready\r\n")));
  add(1.520, pb::tcp4(me, ftp, 50003, 21, 0x18, 400, 322, bytes("USER bob\r\n")));
  add(1.540, pb::tcp4(ftp, me, 21, 50003, 0x18, 322, 410, bytes("331 Password required\r\n")));
  add(1.560, pb::tcp4(me, ftp, 50003, 21, 0x18, 410, 345, bytes("PASS hunter2\r\n")));

  // A SYN that never gets an answer (retransmitted once)
  add(2.000, pb::tcp4(me, "10.1.1.9", 50004, 22, 0x02, 4242, 0));
  add(3.000, pb::tcp4(me, "10.1.1.9", 50004, 22, 0x02, 4242, 0));

  // ICMP ping and traceroute-style reply
  add(3.500, pb::icmp4(me, gw, 8, 0, bytes("abcdefghijklmnopqrstuvwabcdefghi")));
  add(3.501, pb::icmp4(gw, me, 0, 0, bytes("abcdefghijklmnopqrstuvwabcdefghi")));
  add(3.600, pb::icmp4("10.9.9.1", me, 11, 0, bytes("original header")));

  // Background chatter: NTP, mDNS, SSDP
  Bytes ntp(48, 0);
  ntp[0] = 0x23;
  add(4.000, pb::udp4(me, "129.6.15.28", 40123, 123, ntp));
  add(4.001, pb::udp4("192.168.1.30", "224.0.0.251", 5353, 5353, pb::dnsQuery(0, "_printer._tcp.local", 12)));
  add(4.010, pb::udp4("192.168.1.31", "239.255.255.250", 50123, 1900, bytes("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nST: ssdp:all\r\n\r\n")));

  // QUIC Initial to port 443
  Bytes q = {0xc0, 0, 0, 0, 1, 4, 1, 2, 3, 4, 0};
  q.resize(120, 0xa5);
  add(4.500, pb::udp4(me, "142.250.80.46", 55555, 443, q));

  // IPv6 DNS query
  Bytes a6 = {0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10}, b6 = {0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01};
  add(5.000, pb::udp6(a6, b6, 41000, 53, pb::dnsQuery(0x2222, "ipv6.example.org", 28)));

  // A large transfer segment and a second TLS site
  add(5.500, pb::tcp4("93.184.216.34", me, 80, 50005, 0x18, 1, 1, Bytes(1400, 'A')));
  add(6.000, pb::tcp4(me, "151.101.1.69", 50010, 443, 0x18, 1, 1, pb::tlsClientHello("www.wikipedia.org")));
  return v;
}

// Traffic that should raise security findings: scans, a flood, ARP spoofing, DNS tunneling, bad certificates, ...
inline std::vector<Frame> suspicious() {
  std::vector<Frame> v;
  auto add = [&](double t, Bytes b) { v.push_back({t, std::move(b)}); };
  const std::string victim = "192.168.1.10";

  // Vertical port scan: 26 ports on one host in 0.5 s
  for (unsigned i = 0; i < 26; ++i) add(0.1 + 0.02 * i, pb::tcp4("10.66.6.6", victim, 40000, 20 + i, 0x02, 7000 + i, 0));
  // Horizontal sweep: port 22 on 30 hosts
  for (unsigned i = 1; i <= 30; ++i) add(1.0 + 0.02 * i, pb::tcp4("10.66.6.7", "192.168.1." + std::to_string(i), 41000, 22, 0x02, 9000 + i, 0));
  // SYN flood from many spoofed sources
  for (unsigned i = 0; i < 150; ++i) add(2.0 + 0.004 * i, pb::tcp4("172.16." + std::to_string(i / 200) + "." + std::to_string(i % 200 + 1), victim, 30000 + i, 80, 0x02, i * 17, 0));
  // ARP: the gateway answers from two different MACs
  add(3.0, pb::arpFrom(2, "192.168.1.1", 2, victim));
  add(3.5, pb::arpFrom(2, "192.168.1.1", 99, victim));
  // DNS tunneling: long random-looking labels under one domain
  for (unsigned i = 0; i < 10; ++i) {
    std::string label;
    for (unsigned k = 0; k < 48; ++k) label += "abcdefghijklmnopqrstuvwxyz0123456789"[(i * 131 + k * 17 + k * k * 7) % 36];
    add(4.0 + 0.1 * i, pb::udp4(victim, "192.168.1.1", 45000 + i, 53, pb::dnsQuery(100 + i, label + ".t.evil-tunnel.net", 16)));
  }
  // TLS servers: expired, expiring soon, not yet valid + self-signed, legacy version with a broken cipher
  const std::string srv = "203.0.113.5";
  add(5.0, pb::tcp4(srv, victim, 443, 50100, 0x18, 100, 100, pb::tlsCertificate("Old CA", "240101000000", "251231235959", "old.example.com")));
  add(5.1, pb::tcp4(srv, victim, 443, 50101, 0x18, 100, 100, pb::tlsCertificate("Some CA", "250101000000", "260115000000", "soon.example.com")));
  add(5.2, pb::tcp4(srv, victim, 443, 50102, 0x18, 100, 100, pb::tlsCertificate("selfie.example.com", "270101000000", "280101000000", "selfie.example.com")));
  add(5.3, pb::tcp4(srv, victim, 443, 50103, 0x18, 100, 100, pb::tlsServerHello(0x0301, 0x0005)));
  // Two DHCP servers answering
  add(6.0, pb::udp4("192.168.1.1", "255.255.255.255", 67, 68, pb::dhcpReply("192.168.1.1", "192.168.1.50", 2)));
  add(6.1, pb::udp4("192.168.1.250", "255.255.255.255", 67, 68, pb::dhcpReply("192.168.1.250", "192.168.1.51", 2)));
  // ICMP redirect and a cleartext login
  add(7.0, pb::icmp4("192.168.1.99", victim, 5, 1, pb::bytes("redirect")));
  add(7.1, pb::tcp4(victim, "10.1.1.6", 50200, 21, 0x18, 1, 1, pb::bytes("PASS hunter2\r\n")));
  return v;
}

}  // namespace sample
