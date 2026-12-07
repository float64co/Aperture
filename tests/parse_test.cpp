// (C) Float64 2016 MIT license

// Tests for packet decoding and protocol recognition.

#include <cassert>
#include <iostream>

#include "packet_builder.hpp"
#include "parse/decode.hpp"
#include "parse/md5.hpp"

using namespace pb;

// dec decodes a built frame.
static aperture::PacketInfo dec(const Bytes& f) { return aperture::decode(f.data(), f.size()); }

// hasNote searches a packet's analysis notes.
static bool hasNote(const aperture::PacketInfo& p, const std::string& needle) {
  for (auto& n : p.notes) if (n.find(needle) != std::string::npos) return true;
  return false;
}

int main() {
  assert(aperture::md5hex("") == "d41d8cd98f00b204e9800998ecf8427e");
  assert(aperture::md5hex("abc") == "900150983cd24fb0d6963f7d28e17f72");

  auto syn = dec(tcp4("10.0.0.1", "10.0.0.2", 51234, 443, 0x02, 1000, 0));
  assert(syn.proto == "TCP");
  assert(syn.src == "10.0.0.1" && syn.dst == "10.0.0.2");
  assert(syn.summary == "51234 -> 443 [SYN]");
  assert(syn.tcpSeq == 1000 && syn.hasPorts);

  auto f = tcp4("10.0.0.1", "10.0.0.2", 1, 2, 0x02, 0, 0);
  assert(aperture::decode(f.data(), 10).proto == "?");
  assert(aperture::decode(f.data(), 20).summary == "truncated IPv4");
  assert(aperture::hexdump(f.data(), 20).size() == 2);

  auto http = dec(tcp4("10.0.0.1", "93.184.216.34", 51234, 80, 0x18, 1, 1,
      bytes("GET /login?user=bob&password=hunter2 HTTP/1.1\r\nHost: example.com\r\n"
            "Authorization: Basic YWxpY2U6c2VjcmV0\r\n\r\n")));
  assert(http.proto == "HTTP");
  assert(http.credentials.size() == 2);  // basic auth + query password (with its user)
  assert(http.credentials[0].detail == "alice:secret");

  auto dns = dec(udp4("10.0.0.1", "10.0.0.53", 40000, 53, dnsQuery(0x1234, "example.com")));
  assert(dns.proto == "DNS" && dns.summary == "Query example.com  A");
  auto dnsA = dec(udp4("10.0.0.53", "10.0.0.1", 53, 40000, dnsAnswerA(0x1234, "example.com", "93.184.216.34")));
  assert(dnsA.dnsAnswers.size() == 1 && dnsA.dnsAnswers[0].ip == "93.184.216.34");

  auto tls = dec(tcp4("10.0.0.1", "10.0.0.2", 51234, 443, 0x18, 1, 1, tlsClientHello("a.io")));
  assert(tls.proto == "TLS" && tls.summary == "ClientHello  SNI a.io" && tls.sni == "a.io");
  assert(hasNote(tls, "JA3 fingerprint"));
  assert(hasNote(tls, "ALPN protocols: h2 http/1.1"));

  auto irc = dec(tcp4("10.0.0.9", "10.0.0.1", 6667, 51234, 0x18, 1, 1, bytes("@time=2024 :bob!b@host PRIVMSG #chat :hi there\r\n")));
  assert(irc.proto == "IRC");
  auto ircPass = dec(tcp4("10.0.0.1", "10.0.0.9", 51234, 6667, 0x18, 1, 1, bytes("PASS sekrit\r\nNICK bob\r\n")));
  assert(ircPass.proto == "IRC" && ircPass.credentials.size() == 1);
  assert(dec(tcp4("10.0.0.1", "10.0.0.9", 51234, 6667, 0x18, 1, 1, bytes("hello world not irc\r\n"))).proto == "TCP");

  auto ftp = dec(tcp4("10.0.0.1", "10.0.0.9", 51234, 21, 0x18, 1, 1, bytes("USER anonymous\r\n")));
  assert(ftp.proto == "FTP" && ftp.credentials.size() == 1);  // must not be mistaken for IRC USER
  auto smtp = dec(tcp4("10.0.0.1", "10.0.0.9", 51234, 587, 0x18, 1, 1, bytes("AUTH PLAIN AGJvYgBwdw==\r\n")));
  assert(smtp.proto == "SMTP" && smtp.credentials.size() == 1 && smtp.credentials[0].detail == ":bob:pw");

  auto ntp = dec(udp4("10.0.0.1", "10.0.0.2", 40000, 123, [] { Bytes b(48, 0); b[0] = 0x23; return b; }()));
  assert(ntp.proto == "NTP");
  auto quic = dec(udp4("10.0.0.1", "10.0.0.2", 40000, 443, [] { Bytes b = {0xc0, 0, 0, 0, 1, 4, 1, 2, 3, 4, 0}; b.resize(60); return b; }()));
  assert(quic.proto == "QUIC");
  auto h2 = dec(tcp4("10.0.0.1", "10.0.0.2", 40000, 8080, 0x18, 1, 1, bytes("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")));
  assert(h2.proto == "HTTP2");
  auto ssdp = dec(udp4("10.0.0.1", "239.255.255.250", 40000, 1900, bytes("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n\r\n")));
  assert(ssdp.proto == "SSDP");

  auto arpq = dec(arp(1, "10.0.0.1", "10.0.0.2"));
  assert(arpq.proto == "ARP" && arpq.summary == "Who has 10.0.0.2? Tell 10.0.0.1");
  auto ping = dec(icmp4("10.0.0.1", "10.0.0.2", 8, 0, bytes("abcdefgh")));
  assert(ping.proto == "ICMP" && ping.summary == "echo request (ping)");

  std::cout << "ok\n";
}
