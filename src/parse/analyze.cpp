// (C) Float64 2016 MIT license

// Application-layer analysis.
//
// analyze() adds the plain-language notes that apply to any packet (address
// type, TTL, service, TCP and ICMP meaning), then analyzePayload() tries each
// protocol recogniser in turn until one claims the payload.
//
// The input is whatever someone chose to put on the network. Parsers here treat
// every length and offset as hostile, and cap how much they will list.

#include "parse/analyze.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "dissect/common.hpp"
#include "dissect/dissectors.hpp"
#include "parse/format.hpp"

namespace aperture {
namespace {

using namespace fmt;

// num is shorthand for std::to_string in the string building below.
std::string num(unsigned long v) { return std::to_string(v); }

// serviceName maps a well-known port to a service name, or nullptr.
const char* serviceName(unsigned port) {
  switch (port) {
    case 20: case 21: return "FTP";
    case 22: return "SSH";
    case 23: return "Telnet";
    case 25: return "SMTP";
    case 53: return "DNS";
    case 67: case 68: return "DHCP";
    case 80: return "HTTP";
    case 110: return "POP3";
    case 123: return "NTP";
    case 137: case 138: case 139: return "NetBIOS";
    case 143: return "IMAP";
    case 161: return "SNMP";
    case 443: return "HTTPS";
    case 445: return "SMB";
    case 465: case 587: return "SMTP (submission)";
    case 853: return "DNS-over-TLS";
    case 993: return "IMAPS";
    case 995: return "POP3S";
    case 1883: return "MQTT";
    case 1900: return "SSDP/UPnP";
    case 3306: return "MySQL";
    case 3389: return "RDP";
    case 5353: return "mDNS";
    case 5355: return "LLMNR";
    case 5432: return "PostgreSQL";
    case 5900: return "VNC";
    case 6379: return "Redis";
    case 6667: return "IRC";
    case 6697: return "IRC (TLS)";
    case 8080: return "HTTP (alt)";
    case 8443: return "HTTPS (alt)";
    case 27017: return "MongoDB";
    case 51820: return "WireGuard";
    default: return nullptr;
  }
}

// classify describes the scope of an address: private, public, loopback,
// multicast and so on. It returns "" for text that is not an IP address.
std::string classify(const std::string& a) {
  if (a.find(':') != std::string::npos) {
    if (a == "::1") return "loopback";
    if (a == "::") return "unspecified";
    unsigned first = static_cast<unsigned>(std::strtoul(a.c_str(), nullptr, 16));
    if ((first & 0xffc0) == 0xfe80) return "link-local";
    if ((first & 0xff00) == 0xff00) return "multicast";
    if ((first & 0xfe00) == 0xfc00) return "unique-local (private)";
    return "global";
  }
  unsigned o[4];
  if (std::sscanf(a.c_str(), "%u.%u.%u.%u", &o[0], &o[1], &o[2], &o[3]) != 4) return "";
  if (o[0] == 127) return "loopback";
  if (o[0] == 10 || (o[0] == 172 && o[1] >= 16 && o[1] <= 31) || (o[0] == 192 && o[1] == 168))
    return "private (RFC1918)";
  if (o[0] == 169 && o[1] == 254) return "link-local";
  if (o[0] == 100 && o[1] >= 64 && o[1] <= 127) return "carrier-grade NAT";
  if (o[0] >= 224 && o[0] <= 239) return "multicast";
  if (o[0] == 255 && o[1] == 255 && o[2] == 255 && o[3] == 255) return "broadcast";
  if (o[0] == 0) return "unspecified";
  return "public";
}

// tcpMeaning turns TCP flags into a sentence.
std::string tcpMeaning(unsigned f, std::size_t payload) {
  bool syn = f & 0x02, ack = f & 0x10, fin = f & 0x01, rst = f & 0x04, psh = f & 0x08;
  if (syn && !ack) return "connection request (handshake step 1 of 3)";
  if (syn && ack) return "connection accepted (handshake step 2 of 3)";
  if (rst) return ack ? "connection aborted / refused (RST)" : "connection reset (RST)";
  if (fin) return "sender is closing its side of the connection";
  if (payload == 0 && ack) return "pure ACK: acknowledges data, carries none (or keep-alive)";
  if (payload && psh) return "application data, sender asks receiver to deliver it now (PSH)";
  if (payload) return "application data segment";
  return "";
}

// icmpMeaning turns an ICMP type into a sentence.
std::string icmpMeaning(int t, bool v6) {
  if (!v6) {
    switch (t) {
      case 0: return "echo reply (ping response)"; case 3: return "destination unreachable";
      case 5: return "redirect"; case 8: return "echo request (ping)";
      case 11: return "time exceeded (TTL expired, used by traceroute)"; default: return "";
    }
  }
  switch (t) {
    case 1: return "destination unreachable"; case 3: return "time exceeded";
    case 128: return "echo request (ping)"; case 129: return "echo reply (ping response)";
    case 133: return "router solicitation"; case 134: return "router advertisement";
    case 135: return "neighbor solicitation (IPv6 'ARP')"; case 136: return "neighbor advertisement";
    default: return "";
  }
}

// quotedPacket reads the start of the packet that an ICMP error quotes, which
// says what actually failed.
void quotedPacket(const u8* d, std::size_t n, bool v6, PacketInfo& p) {
  std::size_t header = 40;
  unsigned proto = 0;
  std::string src, dst;
  if (v6) {
    if (n < 40) return;
    proto = d[6];
    src = fmtV6(d + 8);
    dst = fmtV6(d + 24);
  } else {
    header = n ? (d[0] & 0x0f) * 4u : 0;
    if (n < 20 || (d[0] >> 4) != 4 || header < 20 || header > n) return;
    proto = d[9];
    src = fmtV4(d + 12);
    dst = fmtV4(d + 16);
  }
  const bool ports = (proto == 6 || proto == 17) && n >= header + 4;
  const std::string what = proto == 6 ? "TCP" : proto == 17 ? "UDP" : proto == 1 || proto == 58 ? "ICMP" : "protocol " + num(proto);
  std::string from = src, to = dst;
  if (ports) {
    from += ":" + num(be16(d + header));
    to += ":" + num(be16(d + header + 2));
    dissect::field(p, "icmp.orig_dport", be16(d + header + 2));
  }
  dissect::field(p, "icmp.orig_src", src);
  dissect::field(p, "icmp.orig_dst", dst);
  p.notes.push_back("  about this packet: " + what + " " + from + " -> " + to);
  p.summary += "  (" + what + " " + from + " -> " + to + ")";
}

}  // namespace

// analyze adds the notes common to all packets, then looks inside the payload.
void analyze(const u8* f, std::size_t n, std::size_t wireLen, PacketInfo& p, const u8* message, std::size_t messageLen) {
  // Frame
  std::string frame = "Frame: " + num(wireLen ? wireLen : n) + " bytes on wire";
  if (wireLen && wireLen > n) frame += " (" + num(n) + " captured)";
  p.notes.push_back(frame);

  // Addresses
  if (p.ipProto >= 0 || p.proto == "ARP") {
    std::string cs = classify(p.src), cd = classify(p.dst);
    if (!cs.empty()) p.notes.push_back("Source " + p.src + ": " + cs);
    if (!cd.empty()) p.notes.push_back("Dest   " + p.dst + ": " + cd);
  }
  if (p.ttl >= 0) {
    int init = p.ttl <= 32 ? 32 : p.ttl <= 64 ? 64 : p.ttl <= 128 ? 128 : 255;
    const char* os = init == 64 ? "Linux/macOS/Android-like" : init == 128 ? "Windows-like" : init == 255 ? "network gear/Solaris-like" : "old/embedded";
    p.notes.push_back("TTL " + num(p.ttl) + ": initial likely " + num(init) + " (" + os + "), ~" + num(init - p.ttl) + " hops traveled");
  }

  // Ports / direction
  if (p.hasPorts) {
    const char* proto = p.ipProto == 6 ? "tcp" : "udp";
    const char* sd = serviceName(p.dport);
    const char* ss = serviceName(p.sport);
    if (sd && !ss) p.notes.push_back(std::string("Service: ") + sd + " (" + num(p.dport) + "/" + proto + ")  client -> server");
    else if (ss && !sd) p.notes.push_back(std::string("Service: ") + ss + " (" + num(p.sport) + "/" + proto + ")  server -> client");
    else if (sd && ss) p.notes.push_back(std::string("Service: ") + sd + " / " + ss);
    else p.notes.push_back("Service: no well-known port" + std::string(p.sport >= 32768 ? "; source looks ephemeral -> likely client side" : ""));
  }

  // ARP
  if (p.proto == "ARP") {
    if (p.src == p.dst) p.notes.push_back("Gratuitous ARP: host announcing/refreshing its own address");
    else if (p.summary.rfind("Who has", 0) == 0) p.notes.push_back("ARP request: asking the LAN which MAC owns " + p.dst);
    else p.notes.push_back("ARP reply: answers an earlier request");
  }

  // TCP semantics
  if (p.ipProto == 6 && p.hasPorts) {
    std::string m = tcpMeaning(p.tcpFlags, p.payloadLen);
    if (!m.empty()) p.notes.push_back("TCP: " + m);
  }

  // ICMP
  if (p.icmpType >= 0) {
    std::string m = icmpMeaning(p.icmpType, p.ipProto == 58);
    if (!m.empty()) { p.notes.push_back("ICMP: " + m); p.summary = m; }
    dissect::field(p, "icmp.type", static_cast<unsigned>(p.icmpType));
    const bool v6 = p.ipProto == 58;
    const bool error = v6 ? p.icmpType >= 1 && p.icmpType <= 4 : p.icmpType == 3 || p.icmpType == 5 || p.icmpType == 11 || p.icmpType == 12;
    if (error && p.payloadOff + p.payloadLen <= n) quotedPacket(f + p.payloadOff, p.payloadLen, v6, p);
  }

  if (message) {
    analyzePayload(message, messageLen, p);
    return;
  }
  if (p.payloadLen == 0 || p.payloadOff + p.payloadLen > n) return;
  analyzePayload(f + p.payloadOff, p.payloadLen, p);
}

// The next three functions expose internal helpers to the decryption and
// HTTP-reassembly code, which find these structures outside single packets.
void analyzeTlsHandshake(const u8* body, std::size_t n, PacketInfo& p) { dissect::tlsHandshakeMessages(body, n, p, true); }

std::string classifyAddress(const std::string& ip) { return classify(ip); }

void scanFormCredentials(const std::string& body, PacketInfo& p) { dissect::scanFormCreds(body, p); }

}  // namespace aperture
