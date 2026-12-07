// (C) Float64 2016 MIT license
#pragma once
// Test/sample helpers: build raw Ethernet frames byte by byte.
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

namespace pb {

using Bytes = std::vector<std::uint8_t>;

// Small helpers for appending big-endian fields. Checksums are left zero because
// Aperture does not verify them.
inline Bytes bytes(const std::string& s) { return Bytes(s.begin(), s.end()); }

inline std::array<std::uint8_t, 4> ip4(const std::string& s) {
  unsigned a, b, c, d;
  std::sscanf(s.c_str(), "%u.%u.%u.%u", &a, &b, &c, &d);
  return {std::uint8_t(a), std::uint8_t(b), std::uint8_t(c), std::uint8_t(d)};
}

inline void put16(Bytes& v, unsigned x) { v.push_back(std::uint8_t(x >> 8)); v.push_back(std::uint8_t(x)); }
inline void put32(Bytes& v, std::uint32_t x) { put16(v, x >> 16); put16(v, x & 0xffff); }
inline void append(Bytes& v, const Bytes& o) { v.insert(v.end(), o.begin(), o.end()); }

inline Bytes eth(unsigned ethertype, const Bytes& payload) {
  Bytes v = {0x02, 0, 0, 0, 0, 0x02, 0x02, 0, 0, 0, 0, 0x01};
  put16(v, ethertype);
  append(v, payload);
  if (v.size() < 60) v.resize(60, 0);  // Ethernet minimum, like real hardware
  return v;
}

inline Bytes ipv4(std::uint8_t proto, const std::string& src, const std::string& dst, const Bytes& l4,
                  unsigned ttl = 64) {
  Bytes v = {0x45, 0};
  put16(v, unsigned(20 + l4.size()));
  put16(v, 0x1234);
  put16(v, 0x4000);
  v.push_back(std::uint8_t(ttl));
  v.push_back(proto);
  put16(v, 0);
  for (auto b : ip4(src)) v.push_back(b);
  for (auto b : ip4(dst)) v.push_back(b);
  append(v, l4);
  return v;
}

inline Bytes tcp4(const std::string& src, const std::string& dst, unsigned sp, unsigned dp, unsigned flags,
                  std::uint32_t seq, std::uint32_t ack, const Bytes& payload = {}, unsigned win = 64240,
                  unsigned ttl = 64) {
  Bytes t;
  put16(t, sp); put16(t, dp); put32(t, seq); put32(t, ack);
  t.push_back(0x50); t.push_back(std::uint8_t(flags));
  put16(t, win); put16(t, 0); put16(t, 0);
  append(t, payload);
  return eth(0x0800, ipv4(6, src, dst, t, ttl));
}

inline Bytes udp4(const std::string& src, const std::string& dst, unsigned sp, unsigned dp, const Bytes& payload,
                  unsigned ttl = 64) {
  Bytes u;
  put16(u, sp); put16(u, dp); put16(u, unsigned(8 + payload.size())); put16(u, 0);
  append(u, payload);
  return eth(0x0800, ipv4(17, src, dst, u, ttl));
}

inline Bytes icmp4(const std::string& src, const std::string& dst, unsigned type, unsigned code,
                   const Bytes& payload = {}) {
  Bytes i = {std::uint8_t(type), std::uint8_t(code), 0, 0, 0, 1, 0, 1};
  append(i, payload);
  return eth(0x0800, ipv4(1, src, dst, i));
}

inline Bytes arp(unsigned op, const std::string& sip, const std::string& tip) {
  Bytes a = {0, 1, 8, 0, 6, 4};
  put16(a, op);
  for (auto b : Bytes{2, 0, 0, 0, 0, 2}) a.push_back(b);
  for (auto b : ip4(sip)) a.push_back(b);
  for (auto b : Bytes{0, 0, 0, 0, 0, 0}) a.push_back(b);
  for (auto b : ip4(tip)) a.push_back(b);
  return eth(0x0806, a);
}

// ARP whose sender MAC differs per `macId`, to model two machines claiming one IP.
inline Bytes arpFrom(unsigned op, const std::string& sip, unsigned macId, const std::string& tip) {
  Bytes a = {0, 1, 8, 0, 6, 4};
  put16(a, op);
  for (auto b : Bytes{2, 0, 0, 0, 0, std::uint8_t(macId)}) a.push_back(b);
  for (auto b : ip4(sip)) a.push_back(b);
  for (auto b : Bytes{0, 0, 0, 0, 0, 0}) a.push_back(b);
  for (auto b : ip4(tip)) a.push_back(b);
  return eth(0x0806, a);
}

inline Bytes dhcpReply(const std::string& serverIp, const std::string& yiaddr, unsigned msgType) {
  Bytes d = {2, 1, 6, 0, 0x39, 0x03, 0xf3, 0x26, 0, 0, 0, 0, 0, 0, 0, 0};
  for (auto b : ip4(yiaddr)) d.push_back(b);
  for (int i = 0; i < 8; ++i) d.push_back(0);
  d.insert(d.end(), 16, 0); d.insert(d.end(), 64, 0); d.insert(d.end(), 128, 0);
  d.insert(d.end(), {0x63, 0x82, 0x53, 0x63, 53, 1, std::uint8_t(msgType), 54, 4});
  for (auto b : ip4(serverIp)) d.push_back(b);
  d.push_back(255);
  return d;
}

// ServerHello (no extensions) with a chosen version and cipher, in its own TLS record.
inline Bytes tlsServerHello(unsigned version, unsigned cipher) {
  Bytes body;
  put16(body, version);
  body.insert(body.end(), 32, 0x22);
  body.push_back(0);
  put16(body, cipher);
  body.push_back(0);
  Bytes hs = {2, std::uint8_t(body.size() >> 16), std::uint8_t(body.size() >> 8), std::uint8_t(body.size())};
  append(hs, body);
  Bytes rec = {0x16, 3, 3};
  put16(rec, unsigned(hs.size()));
  append(rec, hs);
  return rec;
}

// A Certificate handshake whose "certificate" has just the pieces Aperture looks at: issuer CN, validity times, subject CN.
// Times are UTCTime strings such as "251231235959".
inline Bytes tlsCertificate(const std::string& issuerCN, const std::string& notBefore, const std::string& notAfter, const std::string& subjectCN) {
  auto cn = [&](const std::string& n) {
    Bytes v = {0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, std::uint8_t(n.size())};
    append(v, bytes(n));
    return v;
  };
  auto tm = [&](const std::string& t) {
    Bytes v = {0x17, 0x0d};
    append(v, bytes(t + "Z"));
    return v;
  };
  Bytes der = {0x30, 0x82, 0x01, 0x00};
  append(der, cn(issuerCN)); append(der, tm(notBefore)); append(der, tm(notAfter)); append(der, cn(subjectCN));
  Bytes certs = {std::uint8_t(der.size() >> 16), std::uint8_t(der.size() >> 8), std::uint8_t(der.size())};
  append(certs, der);
  Bytes body = {std::uint8_t(certs.size() >> 16), std::uint8_t(certs.size() >> 8), std::uint8_t(certs.size())};
  append(body, certs);
  Bytes hs = {11, std::uint8_t(body.size() >> 16), std::uint8_t(body.size() >> 8), std::uint8_t(body.size())};
  append(hs, body);
  Bytes rec = {0x16, 3, 3};
  put16(rec, unsigned(hs.size()));
  append(rec, hs);
  return rec;
}

// Rewrites the source MAC's last byte, to model several machines on one LAN.
inline Bytes withMac(Bytes frame, unsigned id) {
  frame[11] = std::uint8_t(id);
  return frame;
}

inline Bytes addr6(const std::string& groups) {  // "fe80:0:0:0:0:0:0:1" -> 16 bytes (no :: shorthand)
  Bytes b;
  unsigned g;
  const char* p = groups.c_str();
  while (*p) {
    g = unsigned(std::strtoul(p, const_cast<char**>(&p), 16));
    b.push_back(std::uint8_t(g >> 8)); b.push_back(std::uint8_t(g));
    if (*p == ':') ++p;
  }
  return b;
}

inline Bytes ipv6(std::uint8_t next, const Bytes& src16, const Bytes& dst16, const Bytes& l4, unsigned hop = 64) {
  Bytes v = {0x60, 0, 0, 0};
  put16(v, unsigned(l4.size()));
  v.push_back(next); v.push_back(std::uint8_t(hop));
  append(v, src16); append(v, dst16); append(v, l4);
  return eth(0x86dd, v);
}

// ICMPv6: type, code 0, checksum 0, four bytes of type-specific header, then the body.
inline Bytes icmp6(const Bytes& src16, const Bytes& dst16, unsigned type, const Bytes& extra4, const Bytes& body) {
  Bytes m = {std::uint8_t(type), 0, 0, 0};
  append(m, extra4); append(m, body);
  return ipv6(58, src16, dst16, m, 255);
}

inline Bytes udp6(const Bytes& src16, const Bytes& dst16, unsigned sp, unsigned dp, const Bytes& payload) {
  Bytes u;
  put16(u, sp); put16(u, dp); put16(u, unsigned(8 + payload.size())); put16(u, 0);
  append(u, payload);
  Bytes v = {0x60, 0, 0, 0};
  put16(v, unsigned(u.size()));
  v.push_back(17); v.push_back(64);
  append(v, src16); append(v, dst16); append(v, u);
  return eth(0x86dd, v);
}

inline Bytes dnsName(const std::string& name) {
  Bytes v;
  std::size_t pos = 0;
  while (pos < name.size()) {
    std::size_t dot = name.find('.', pos);
    if (dot == std::string::npos) dot = name.size();
    v.push_back(std::uint8_t(dot - pos));
    for (std::size_t i = pos; i < dot; ++i) v.push_back(std::uint8_t(name[i]));
    pos = dot + 1;
  }
  v.push_back(0);
  return v;
}

inline Bytes dnsQuery(unsigned id, const std::string& name, unsigned qtype = 1) {
  Bytes d;
  put16(d, id); put16(d, 0x0100); put16(d, 1); put16(d, 0); put16(d, 0); put16(d, 0);
  append(d, dnsName(name));
  put16(d, qtype); put16(d, 1);
  return d;
}

inline Bytes dnsResponse(unsigned id, const std::string& name, unsigned rcode) {
  Bytes d;
  put16(d, id); put16(d, 0x8180 | rcode); put16(d, 1); put16(d, 0); put16(d, 0); put16(d, 0);
  append(d, dnsName(name));
  put16(d, 1); put16(d, 1);
  return d;
}

inline Bytes dnsAnswerA(unsigned id, const std::string& name, const std::string& ip) {
  Bytes d;
  put16(d, id); put16(d, 0x8180); put16(d, 1); put16(d, 1); put16(d, 0); put16(d, 0);
  append(d, dnsName(name));
  put16(d, 1); put16(d, 1);
  put16(d, 0xc00c); put16(d, 1); put16(d, 1); put32(d, 300); put16(d, 4);
  for (auto b : ip4(ip)) d.push_back(b);
  return d;
}

// A well-formed TLS 1.2/1.3-style ClientHello with SNI, ALPN and supported_versions.
inline Bytes tlsClientHelloEx(const std::string& sni, const std::vector<unsigned>& ciphers) {
  Bytes ext;
  if (!sni.empty()) {  // server_name
    Bytes sn;
    sn.push_back(0); put16(sn, unsigned(sni.size())); append(sn, bytes(sni));
    Bytes lst; put16(lst, unsigned(sn.size())); append(lst, sn);
    put16(ext, 0); put16(ext, unsigned(lst.size())); append(ext, lst);
  }
  {  // supported_groups
    put16(ext, 10); put16(ext, 6); put16(ext, 4); put16(ext, 0x001d); put16(ext, 0x0017);
  }
  {  // ec_point_formats
    put16(ext, 11); put16(ext, 2); ext.push_back(1); ext.push_back(0);
  }
  {  // ALPN: h2, http/1.1
    Bytes a; a.push_back(2); append(a, bytes("h2")); a.push_back(8); append(a, bytes("http/1.1"));
    Bytes lst; put16(lst, unsigned(a.size())); append(lst, a);
    put16(ext, 16); put16(ext, unsigned(lst.size())); append(ext, lst);
  }
  {  // supported_versions: TLS1.3, TLS1.2
    put16(ext, 43); put16(ext, 5); ext.push_back(4); put16(ext, 0x0304); put16(ext, 0x0303);
  }
  Bytes body;
  put16(body, 0x0303);
  body.insert(body.end(), 32, 0x11);
  body.push_back(0);
  put16(body, unsigned(ciphers.size() * 2));
  for (unsigned c : ciphers) put16(body, c);
  body.push_back(1); body.push_back(0);
  put16(body, unsigned(ext.size()));
  append(body, ext);
  Bytes hs = {1, std::uint8_t(body.size() >> 16), std::uint8_t(body.size() >> 8), std::uint8_t(body.size())};
  append(hs, body);
  Bytes rec = {0x16, 3, 1};
  put16(rec, unsigned(hs.size()));
  append(rec, hs);
  return rec;
}

inline Bytes tlsClientHello(const std::string& sni) { return tlsClientHelloEx(sni, {0x1301, 0xc02f, 0x002f}); }

}  // namespace pb
