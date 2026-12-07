// (C) Float64 2016 MIT license
#pragma once
// Package parse: turning raw Ethernet frames into something a person can read.
//
// decode() walks a frame layer by layer (Ethernet, VLAN, IPv4/IPv6/ARP, then
// TCP/UDP/ICMP) and returns a PacketInfo. Application protocols are recognised
// afterwards by analyze() (see analyze.hpp).
//
// Everything here is a pure function over bytes: no sockets, no files, no OS
// headers. The input is untrusted network data, so every read is bounds-checked.

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace aperture {

// PacketInfo is everything Aperture knows about one packet from that packet
// alone. The UI, the display filter, the exporters and the findings engine all
// read from it, so the facts they need are extracted once, here.
//
// Facts that need more than one packet (flows, reassembled streams) live in
// core/ instead.
struct PacketInfo {
  std::string src, dst;  // highest layer addresses available
  std::string proto;     // TCP, UDP, DNS, HTTP, TLS, ARP, ...
  std::string summary;
  std::vector<std::string> detail;   // one line per decoded layer
  std::vector<std::string> notes;    // plain-language interpretation
  std::vector<std::string> strings;  // legible text pulled from the payload

  // Named values from the application protocol, for filters such as
  // "http.status >= 400". A name may occur more than once.
  struct Field { const char* name; std::string value; };
  std::vector<Field> fields;

  struct DnsAnswer { std::string name, ip; };
  std::vector<DnsAnswer> dnsAnswers;  // A/AAAA answers, used to learn hostnames

  struct Credential { std::string kind, detail; };
  std::vector<Credential> credentials;  // cleartext secrets spotted in the payload

  std::string sni;  // TLS server name, if seen
  // Facts about a TLS handshake seen in this packet (used by the security findings).
  std::string tlsNegotiated, tlsCipher;
  std::string certSubject, certIssuer, certNotBefore, certNotAfter;  // times as YYYYMMDDhhmmss (UTC)
  bool certSelfSigned = false;
  std::vector<std::string> certSans;  // DNS names the certificate is valid for
  // More facts for the findings engine.
  std::string ja3;                       // JA3 fingerprint of a ClientHello
  bool clientHello = false;              // this packet carries a TLS ClientHello
  bool clientLegacyOnly = false;         // ...that offers no modern cipher suite
  int dnsRcode = -1;                     // DNS response code (-1 for queries / not DNS)
  std::string dnsName;                   // first DNS question
  bool httpLogin = false;                // plain-HTTP request to a login-looking URL
  bool httpPasswordForm = false;         // plain-HTTP response containing a password field
  bool httpSessionCookie = false;        // plain-HTTP request carrying a session-looking cookie

  // Raw facts, handy for coloring/filtering.
  int ipProto = -1;  // -1 = not an IP packet
  int ttl = -1;
  bool v6 = false;
  bool hasPorts = false;
  unsigned sport = 0, dport = 0;
  unsigned tcpFlags = 0;
  std::uint32_t tcpSeq = 0, tcpAck = 0;
  unsigned tcpWin = 0;
  int icmpType = -1;
  std::size_t payloadOff = 0, payloadLen = 0;  // L4 payload within the frame
  bool fragment = false;                       // one piece of a fragmented IP datagram
};

// decode parses one Ethernet frame of len captured bytes.
//
// It never fails: a truncated or malformed frame still yields a PacketInfo
// whose summary says what was wrong.
// Pure function over bytes; no OS headers, safe on every platform.
// wireLen (optional) is the original frame size if it was truncated.
// With analyse false it stops after the transport header, which is much cheaper.
PacketInfo decode(const std::uint8_t* data, std::size_t len, std::size_t wireLen = 0, bool analyse = true);

// hexdump formats data as classic 16-bytes-per-row lines: offset, hex bytes and
// the printable ASCII.
std::vector<std::string> hexdump(const std::uint8_t* data, std::size_t len);

}  // namespace aperture
