// (C) Float64 2016 MIT license
#pragma once
// A scripted capture that exercises most of Aperture: used by tools/mksample (examples/sample.pcap)
// and by the tests, so the shipped sample and the tests can never drift apart.
#include <string>
#include <utility>
#include <vector>

#include "packet_builder.hpp"

namespace sample {

using pb::Bytes;
using pb::bytes;
struct Frame { double t; Bytes data; std::uint32_t wire = 0; };  // wire > 0: original length (a truncated capture)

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
                    "User-Agent: aperture-sample/1.0\r\nAuthorization: Basic YWxpY2U6aHVudGVyMg==\r\n\r\n");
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
  Bytes i1 = bytes("PASS serverpass\r\nNICK alice\r\nUSER alice 0 * :Alice\r\nJOIN #aperture\r\n");
  Bytes i2 = bytes(":irc.example.net 001 alice :Welcome to the network alice\r\n:irc.example.net 353 alice = #aperture :alice bob\r\n");
  Bytes i3 = bytes(":bob!bob@host PRIVMSG #aperture :hello alice, welcome\r\n");
  Bytes i4 = bytes("PRIVMSG NickServ :IDENTIFY s3cret\r\nPRIVMSG #aperture :thanks bob\r\n");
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

  // ---- second wave: each scenario lives in its own time range so the detectors' windows never overlap ----
  auto wire = [&](double t, Bytes b, std::uint32_t w) { v.push_back({t, std::move(b), w}); };
  const std::string me = "192.168.1.10";
  auto handshake = [&](double t, const std::string& c, unsigned cp, const std::string& s, unsigned sp, std::uint32_t seq = 1000) {
    add(t, pb::tcp4(c, s, cp, sp, 0x02, seq, 0));
    add(t + 0.001, pb::tcp4(s, c, sp, cp, 0x12, 5000, seq + 1));
    add(t + 0.002, pb::tcp4(c, s, cp, sp, 0x10, seq + 1, 5001));
  };

  // Cleartext protocols and plain-HTTP risks (banners only, no credentials)
  add(100.0, pb::tcp4(me, "10.2.2.2", 50300, 23, 0x18, 1, 1, pb::bytes("login: ")));
  add(100.1, pb::tcp4("10.2.2.3", me, 110, 50301, 0x18, 1, 1, pb::bytes("+OK POP3 server ready\r\n")));
  add(100.2, pb::tcp4("10.2.2.6", me, 143, 50303, 0x18, 1, 1, pb::bytes("* OK IMAP4 ready\r\n")));
  add(100.3, pb::tcp4(me, "10.2.2.4", 50302, 80, 0x18, 1, 1, pb::bytes("GET /wp-login.php HTTP/1.1\r\nHost: shop.test\r\nCookie: theme=dark; sessionid=abc123\r\n\r\n")));
  add(100.4, pb::tcp4("10.2.2.4", me, 80, 50302, 0x18, 1, 1, pb::bytes("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<form><input type=\"password\" name=\"p\"></form>")));

  // Wide fan-out: one host, 120 destinations, new flow each
  for (unsigned k = 0; k < 120; ++k) add(110.0 + 0.2 * k, pb::udp4("192.168.1.60", "10.50.0." + std::to_string(k % 250 + 1), 40000, 9999, pb::bytes("ping")));

  // Unanswered connection attempts (a later TCP packet triggers the periodic check)
  for (unsigned k = 0; k < 12; ++k) add(140.0 + 0.1 * k, pb::tcp4("192.168.1.61", "10.60.0." + std::to_string(k + 1), 41000 + k, 8080, 0x02, 100 + k, 0));
  add(150.0, pb::tcp4("192.168.1.64", "10.60.9.9", 41100, 8080, 0x02, 5, 0));
  // Refused connections: every SYN answered with RST/ACK
  for (unsigned k = 0; k < 12; ++k) {
    add(160.0 + 0.1 * k, pb::tcp4("192.168.1.62", "10.61.0." + std::to_string(k + 1), 42000 + k, 81, 0x02, 100 + k, 0));
    add(160.05 + 0.1 * k, pb::tcp4("10.61.0." + std::to_string(k + 1), "192.168.1.62", 81, 42000 + k, 0x14, 0, 101 + k));
  }
  // Many resets sent by one host
  for (unsigned k = 0; k < 25; ++k) add(170.0 + 0.05 * k, pb::tcp4("192.168.1.63", "10.62.0.1", 43000 + k, 443, 0x04, 7, 0));
  // Heavy retransmission: the same segment sent again and again
  handshake(180.0, "192.168.1.65", 44000, "10.63.0.1", 5000);
  for (unsigned k = 0; k < 20; ++k) add(181.0 + 0.05 * k, pb::tcp4("192.168.1.65", "10.63.0.1", 44000, 5000, 0x18, 1001, 5001, pb::bytes("retry me")));

  // Impossible source, mixed TTLs, duplicate IP
  add(200.0, pb::udp4("127.0.0.5", me, 5000, 5001, pb::bytes("spoofed")));
  for (unsigned k = 0; k < 6; ++k) add(201.0 + 0.1 * k, pb::tcp4("10.70.0.1", me, 5555, 6666, 0x10, 10 + k, 10, {}, 64240, 52));
  for (unsigned k = 0; k < 6; ++k) add(202.0 + 0.1 * k, pb::tcp4("10.70.0.1", me, 5555, 6666, 0x10, 20 + k, 10, {}, 64240, 118));
  for (unsigned k = 0; k < 4; ++k) add(203.0 + 0.1 * k, pb::withMac(pb::udp4("192.168.1.77", me, 6000, 6001, pb::bytes("who am i")), 5));
  for (unsigned k = 0; k < 4; ++k) add(204.0 + 0.1 * k, pb::withMac(pb::udp4("192.168.1.77", me, 6000, 6001, pb::bytes("who am i")), 6));

  // DNS: NXDOMAIN storm, rebinding (public then private answer), and sheer volume
  for (unsigned k = 0; k < 25; ++k) add(210.0 + 0.5 * k, pb::udp4("192.168.1.1", "192.168.1.20", 53, 40000 + k, pb::dnsResponse(k, "rand" + std::to_string(k * 7919) + ".example.net", 3)));
  add(230.0, pb::udp4("192.168.1.1", me, 53, 41000, pb::dnsAnswerA(1, "rebind.example.org", "93.184.216.34")));
  add(232.0, pb::udp4("192.168.1.1", me, 53, 41001, pb::dnsAnswerA(2, "rebind.example.org", "192.168.1.5")));
  for (unsigned k = 0; k < 4; ++k) wire(240.0 + k, pb::udp4("192.168.1.30", "192.168.1.1", 46000 + k, 53, pb::dnsQuery(300 + k, "bulk" + std::to_string(k) + ".example.com")), 100000);

  // TLS quality: legacy-only client, no SNI, certificate for the wrong name, a very long-lived certificate
  add(250.0, pb::tcp4(me, "203.0.113.50", 50500, 443, 0x18, 1, 1, pb::tlsClientHelloEx("legacy.example", {0x000a, 0x0005, 0x002f})));
  add(250.1, pb::tcp4(me, "203.0.113.51", 50501, 443, 0x18, 1, 1, pb::tlsClientHelloEx("", {0x1301, 0xc02f})));
  add(250.2, pb::tcp4(me, "203.0.113.52", 50502, 443, 0x18, 1, 1, pb::tlsClientHello("wanted.example")));
  add(250.3, pb::tcp4("203.0.113.52", me, 443, 50502, 0x18, 1, 1, pb::tlsCertificate("Real CA", "260101000000", "261201000000", "other.example")));
  add(250.4, pb::tcp4(me, "203.0.113.53", 50503, 443, 0x18, 1, 1, pb::tlsClientHello("long.example")));
  add(250.5, pb::tcp4("203.0.113.53", me, 443, 50503, 0x18, 1, 1, pb::tlsCertificate("Big CA", "200101000000", "300101000000", "long.example")));

  // Beaconing: a handshake to the same external address every 30 s, with a little jitter
  for (unsigned k = 0; k < 10; ++k) handshake(260.0 + 30.0 * k + (k % 3) * 0.4, "192.168.1.40", 47000 + k, "198.51.100.7", 8443, 2000 + k);

  // Exfiltration: a big one-way upload (long packets modelled by their on-the-wire length), and a chatty ICMP tunnel
  handshake(540.0, "192.168.1.41", 48000, "203.0.113.99", 443, 3000);
  for (unsigned k = 0; k < 4; ++k) wire(541.0 + k, pb::tcp4("192.168.1.41", "203.0.113.99", 48000, 443, 0x18, 3001 + k * 100, 5001, pb::Bytes(100, 'x')), 2u << 20);
  for (unsigned k = 0; k < 6; ++k) {
    pb::Bytes junk(400);
    for (std::size_t j = 0; j < junk.size(); ++j) junk[j] = static_cast<std::uint8_t>((j * 131 + k * 17 + j * j * 7) & 0xff);
    add(550.0 + 0.5 * k, pb::icmp4("192.168.1.42", "203.0.113.77", 8, 0, junk));
  }

  // IPv6 link attacks and ARP flooding
  const pb::Bytes ll1 = pb::addr6("fe80:0:0:0:0:0:0:1"), ll2 = pb::addr6("fe80:0:0:0:0:0:0:2"), allNodes = pb::addr6("ff02:0:0:0:0:0:0:1");
  add(560.0, pb::icmp6(ll1, allNodes, 134, pb::Bytes{64, 0, 7, 8}, pb::Bytes(8, 0)));
  add(560.5, pb::icmp6(ll2, allNodes, 134, pb::Bytes{64, 0, 7, 8}, pb::Bytes(8, 0)));
  const pb::Bytes target = pb::addr6("2001:db8:0:0:0:0:0:10");
  add(561.0, pb::withMac(pb::icmp6(ll1, allNodes, 136, pb::Bytes{0x20, 0, 0, 0}, target), 7));
  add(561.5, pb::withMac(pb::icmp6(ll2, allNodes, 136, pb::Bytes{0x20, 0, 0, 0}, target), 8));
  for (unsigned k = 0; k < 35; ++k) add(570.0 + 0.1 * k, pb::arpFrom(1, "192.168.1.90", 9, "192.168.1." + std::to_string(100 + k)));
  for (unsigned k = 0; k < 120; ++k) add(580.0 + 0.025 * k, pb::arpFrom(1, "192.168.1.91", 10, "192.168.1.2"));

  // Protocols on ports that belong to something else
  add(600.0, pb::tcp4(me, "10.3.3.3", 50700, 443, 0x18, 1, 1, pb::bytes("SSH-2.0-OpenSSH_9.0\r\n")));
  add(600.1, pb::tcp4(me, "10.3.3.4", 50701, 443, 0x18, 1, 1, pb::bytes("GET / HTTP/1.1\r\nHost: x\r\n\r\n")));
  add(600.2, pb::tcp4(me, "10.3.3.5", 50702, 443, 0x18, 1, 1, pb::bytes("NICK bot\r\nUSER bot 0 * :bot\r\n")));

  // Brute force: ten FTP login failures, and twelve short SSH sessions
  for (unsigned k = 0; k < 10; ++k) add(610.0 + 0.5 * k, pb::tcp4("10.4.4.4", "192.168.1.50", 21, 49000, 0x18, 100 + k * 25, 1, pb::bytes("530 Login incorrect.\r\n")));
  for (unsigned k = 0; k < 12; ++k) {
    const double t0 = 620.0 + 2.0 * k;
    const unsigned cp = 49100 + k;
    handshake(t0, "192.168.1.51", cp, "10.4.4.5", 22, 100);
    add(t0 + 0.01, pb::tcp4("192.168.1.51", "10.4.4.5", cp, 22, 0x18, 101, 5001, pb::bytes("SSH-2.0-libssh\r\n")));
    add(t0 + 0.02, pb::tcp4("10.4.4.5", "192.168.1.51", 22, cp, 0x18, 5001, 117, pb::bytes("SSH-2.0-OpenSSH_9.0\r\n")));
    add(t0 + 0.03, pb::tcp4("192.168.1.51", "10.4.4.5", cp, 22, 0x11, 117, 5022));
    add(t0 + 0.04, pb::tcp4("10.4.4.5", "192.168.1.51", 22, cp, 0x11, 5022, 118));
  }

  // A flow that goes quiet for 11 minutes, wakes up, and is still open an hour after it began
  handshake(700.0, "192.168.1.52", 49500, "10.5.5.5", 7000, 100);
  for (unsigned k = 0; k < 3; ++k) add(701.0 + k, pb::tcp4("192.168.1.52", "10.5.5.5", 49500, 7000, 0x18, 101 + k * 4, 5001, pb::bytes("data")));
  add(1400.0, pb::tcp4("192.168.1.52", "10.5.5.5", 49500, 7000, 0x18, 113, 5001, pb::bytes("wake")));
  add(4400.0, pb::tcp4("192.168.1.52", "10.5.5.5", 49500, 7000, 0x18, 117, 5001, pb::bytes("still here")));
  return v;
}

}  // namespace sample
