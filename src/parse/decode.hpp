#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace photon {

struct PacketInfo {
  std::string src, dst;  // highest layer addresses available
  std::string proto;     // TCP, UDP, DNS, HTTP, TLS, ARP, ...
  std::string summary;
  std::vector<std::string> detail;   // one line per decoded layer
  std::vector<std::string> notes;    // plain-language interpretation
  std::vector<std::string> strings;  // legible text pulled from the payload

  struct DnsAnswer { std::string name, ip; };
  std::vector<DnsAnswer> dnsAnswers;  // A/AAAA answers, used to learn hostnames

  struct Credential { std::string kind, detail; };
  std::vector<Credential> credentials;  // cleartext secrets spotted in the payload

  std::string sni;  // TLS server name, if seen
  // Facts about a TLS handshake seen in this packet (used by the security findings).
  std::string tlsNegotiated, tlsCipher;
  std::string certSubject, certIssuer, certNotBefore, certNotAfter;  // times as YYYYMMDDhhmmss (UTC)
  bool certSelfSigned = false;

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
};

// Pure function over bytes; no OS headers, safe on every platform.
// wireLen (optional) is the original frame size if it was truncated.
PacketInfo decode(const std::uint8_t* data, std::size_t len, std::size_t wireLen = 0);

std::vector<std::string> hexdump(const std::uint8_t* data, std::size_t len);

}  // namespace photon
