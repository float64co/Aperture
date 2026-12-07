// (C) Float64 2016 MIT license

// TLS records and handshake messages, certificates and JA3.

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <string>
#include <vector>

#include "dissect/common.hpp"
#include "dissect/dissectors.hpp"
#include "parse/md5.hpp"

namespace aperture {
namespace dissect {
namespace {

// tlsVersion names a protocol version number.
std::string tlsVersion(unsigned v) {
  switch (v) {
    case 0x0300: return "SSL 3.0"; case 0x0301: return "TLS 1.0"; case 0x0302: return "TLS 1.1";
    case 0x0303: return "TLS 1.2"; case 0x0304: return "TLS 1.3";
    default: return "0x" + hex(v, 4);
  }
}

// Cursor reads a TLS structure from left to right. Call ok() or skip() before
// u8_() or u16(): the readers themselves do not check.
struct Cursor {
  const u8* d;
  std::size_t n, pos = 0;
  bool ok(std::size_t k) const { return pos + k <= n; }
  bool skip(std::size_t k) { if (!ok(k)) return false; pos += k; return true; }
  unsigned u8_() { return d[pos++]; }
  unsigned u16() { unsigned v = be16(d + pos); pos += 2; return v; }
};

// isGrease spots the reserved values (RFC 8701) that clients add at random.
// They are left out of fingerprints so these stay stable.
bool isGrease(unsigned v) { return (v & 0x0f0f) == 0x0a0a && (v >> 8) == (v & 0xff); }

// cipherName names the cipher suites worth recognising, noting weak ones.
std::string cipherName(unsigned c) {
  switch (c) {
    case 0x1301: return "TLS_AES_128_GCM_SHA256";
    case 0x1302: return "TLS_AES_256_GCM_SHA384";
    case 0x1303: return "TLS_CHACHA20_POLY1305_SHA256";
    case 0xc02b: return "ECDHE-ECDSA-AES128-GCM-SHA256";
    case 0xc02c: return "ECDHE-ECDSA-AES256-GCM-SHA384";
    case 0xc02f: return "ECDHE-RSA-AES128-GCM-SHA256";
    case 0xc030: return "ECDHE-RSA-AES256-GCM-SHA384";
    case 0xcca8: return "ECDHE-RSA-CHACHA20-POLY1305";
    case 0xcca9: return "ECDHE-ECDSA-CHACHA20-POLY1305";
    case 0x009c: return "RSA-AES128-GCM-SHA256 (no forward secrecy)";
    case 0x002f: return "RSA-AES128-SHA (weak)";
    case 0x0035: return "RSA-AES256-SHA (weak)";
    case 0x000a: return "RSA-3DES-SHA (broken)";
    case 0x0005: return "RSA-RC4-SHA (broken)";
    default: return "0x" + hex(c, 4);
  }
}

// derLen reads an ASN.1 DER length (up to two bytes of it) and advances j.
bool derLen(const u8* d, std::size_t n, std::size_t& j, std::size_t& len) {
  if (j >= n) return false;
  u8 b = d[j++];
  if (b < 0x80) { len = b; return true; }
  unsigned k = b & 0x7f;
  if (k == 0 || k > 2 || j + k > n) return false;
  len = 0;
  for (unsigned i = 0; i < k; ++i) len = (len << 8) | d[j++];
  return true;
}

// Heuristic X.509 scan: commonName (2.5.4.3) entries and SubjectAltName dNSNames (2.5.29.17).
void certNames(const u8* d, std::size_t n, std::vector<std::string>& cns, std::vector<std::string>& sans) {
  for (std::size_t i = 0; i + 5 < n; ++i) {
    if (d[i] != 0x06 || d[i + 1] != 3 || d[i + 2] != 0x55) continue;
    if (d[i + 3] == 0x04 && d[i + 4] == 0x03) {
      std::size_t j = i + 5;
      if (j + 2 > n) continue;
      u8 tag = d[j], l = d[j + 1];
      if ((tag == 0x0c || tag == 0x13 || tag == 0x16 || tag == 0x14) && l < 0x80 && j + 2 + l <= n)
        cns.emplace_back(reinterpret_cast<const char*>(d + j + 2), l);
    } else if (d[i + 3] == 0x1d && d[i + 4] == 0x11) {
      std::size_t j = i + 5, len = 0;
      if (j + 3 <= n && d[j] == 1 && d[j + 1] == 1) j += 3;  // critical flag
      if (j >= n || d[j] != 0x04) continue;
      ++j;
      if (!derLen(d, n, j, len) || j >= n || d[j] != 0x30) continue;
      ++j;
      if (!derLen(d, n, j, len)) continue;
      std::size_t end = std::min(n, j + len);
      while (j + 2 <= end) {
        u8 tag = d[j], l = d[j + 1];
        if (l >= 0x80 || j + 2 + l > end) break;
        if (tag == 0x82) sans.emplace_back(reinterpret_cast<const char*>(d + j + 2), l);
        j += 2 + l;
      }
    }
  }
}

// tlsClientHello extracts what the client asks for: SNI, ALPN, versions and
// cipher suites. It also computes the JA3 fingerprint, which identifies the
// client software from the shape of its hello.
void tlsClientHello(const u8* b, std::size_t n, PacketInfo& p) {
  Cursor c{b, n, 0};
  if (!c.ok(2 + 32 + 1)) return;
  unsigned cv = c.u16();
  p.notes.push_back("  client offers up to " + tlsVersion(cv));
  c.skip(32);
  unsigned sl = c.u8_();
  if (!c.skip(sl) || !c.ok(2)) return;
  unsigned cs = c.u16();
  std::vector<unsigned> ciphers;
  if (c.ok(cs)) {
    for (unsigned i = 0; i + 1 < cs; i += 2) ciphers.push_back(be16(b + c.pos + i));
  }
  p.notes.push_back("  " + num(cs / 2) + " cipher suites offered");
  bool weak = false;
  for (unsigned x : ciphers) weak |= (x == 0x000a || x == 0x0005 || x == 0x002f || x == 0x0035);
  if (weak) p.notes.push_back("  offers legacy ciphers (3DES/RC4/CBC-SHA1)");
  if (!c.skip(cs) || !c.ok(1)) return;
  unsigned cm = c.u8_();
  if (!c.skip(cm) || !c.ok(2)) return;
  unsigned el = c.u16();
  std::size_t end = std::min(n, c.pos + el);
  std::vector<unsigned> exts, curves, pfs;
  while (c.pos + 4 <= end) {
    unsigned t = c.u16(), l = c.u16();
    if (c.pos + l > end) break;
    if (!isGrease(t)) exts.push_back(t);
    Cursor e{b, c.pos + l, c.pos};
    if (t == 0 && e.ok(5)) {  // server_name
      e.skip(2);
      if (e.u8_() == 0 && e.ok(2)) {
        unsigned nl = e.u16();
        if (e.ok(nl)) {
          p.sni.assign(reinterpret_cast<const char*>(b + e.pos), nl);
          p.notes.push_back("  SNI (site requested): " + p.sni);
          p.summary = "ClientHello  SNI " + p.sni;
        }
      }
    } else if (t == 16 && e.ok(2)) {  // ALPN
      e.skip(2);
      std::string a;
      while (e.ok(1)) {
        unsigned al = e.u8_();
        if (!e.ok(al)) break;
        a += std::string(reinterpret_cast<const char*>(b + e.pos), al) + " ";
        e.skip(al);
      }
      p.notes.push_back("  ALPN protocols: " + a);
    } else if (t == 43 && e.ok(1)) {  // supported_versions
      unsigned vl = e.u8_();
      std::string v;
      for (unsigned i = 0; i + 1 < vl && e.ok(2); i += 2) {
        unsigned x = e.u16();
        if (!isGrease(x)) v += tlsVersion(x) + " ";
      }
      p.notes.push_back("  supported versions: " + v);
    } else if (t == 10 && e.ok(2)) {  // supported_groups
      unsigned ll = e.u16();
      for (unsigned i = 0; i + 1 < ll && e.ok(2); i += 2) { unsigned x = e.u16(); if (!isGrease(x)) curves.push_back(x); }
    } else if (t == 11 && e.ok(1)) {  // ec_point_formats
      unsigned ll = e.u8_();
      for (unsigned i = 0; i < ll && e.ok(1); ++i) pfs.push_back(e.u8_());
    }
    c.pos += l;
  }
  // JA3 = md5(version,ciphers,extensions,groups,point-formats), GREASE removed.
  auto join = [](const std::vector<unsigned>& v) {
    std::string s;
    for (std::size_t i = 0; i < v.size(); ++i) s += (i ? "-" : "") + std::to_string(v[i]);
    return s;
  };
  std::vector<unsigned> cl;
  for (unsigned x : ciphers) if (!isGrease(x)) cl.push_back(x);
  std::string ja3 = std::to_string(cv) + "," + join(cl) + "," + join(exts) + "," + join(curves) + "," + join(pfs);
  p.ja3 = md5hex(ja3);
  p.notes.push_back("  JA3 fingerprint: " + p.ja3);
  p.clientHello = true;
  bool modern = false;
  for (unsigned x : cl)
    modern |= (x >= 0x1301 && x <= 0x1303) || x == 0xc02b || x == 0xc02c || x == 0xc02f || x == 0xc030 || x == 0xcca8 || x == 0xcca9 ||
              x == 0x009c || x == 0x009d || x == 0x009e || x == 0x009f;
  p.clientLegacyOnly = !cl.empty() && !modern;
}

// tlsServerHello records the version and cipher the server chose. TLS 1.3 hides
// its real version in an extension, which takes precedence.
void tlsServerHello(const u8* b, std::size_t n, PacketInfo& p) {
  Cursor c{b, n, 0};
  if (!c.ok(2 + 32 + 1)) return;
  unsigned ver = c.u16();
  c.skip(32);
  unsigned sl = c.u8_();
  if (!c.skip(sl) || !c.ok(3)) return;
  unsigned cs = c.u16();
  c.skip(1);
  std::string neg = tlsVersion(ver);
  if (c.ok(2)) {
    unsigned el = c.u16();
    std::size_t end = std::min(n, c.pos + el);
    while (c.pos + 4 <= end) {
      unsigned t = c.u16(), l = c.u16();
      if (c.pos + l > end) break;
      if (t == 43 && l == 2) neg = tlsVersion(be16(b + c.pos));
      c.pos += l;
    }
  }
  p.notes.push_back("  server chose " + neg + ", cipher " + cipherName(cs));
  p.tlsNegotiated = neg;
  p.tlsCipher = cipherName(cs);
  p.summary = "ServerHello  " + neg + "  " + cipherName(cs);
}

// tlsCertificate pulls names and validity dates out of the leaf certificate.
//
// This is a byte scan for the relevant ASN.1 patterns, not an X.509 parser. It
// is good enough to describe a certificate, never to validate one.
void tlsCertificate(const u8* b, std::size_t n, std::size_t fullLen, PacketInfo& p) {
  if (n < 6) return;
  std::size_t chain = (std::size_t(b[0]) << 16) | (std::size_t(b[1]) << 8) | b[2];
  std::size_t clen = (std::size_t(b[3]) << 16) | (std::size_t(b[4]) << 8) | b[5];
  std::size_t avail = std::min(clen, n - 6);
  std::vector<std::string> cns, sans;
  certNames(b + 6, avail, cns, sans);
  {  // validity: the first two ASN.1 times in the certificate are notBefore and notAfter
    std::vector<std::string> times;
    for (std::size_t i = 0; i + 2 < avail && times.size() < 2; ++i) {
      const u8* c = b + 6 + i;
      std::size_t want = c[0] == 0x17 && c[1] == 13 ? 12 : c[0] == 0x18 && c[1] == 15 ? 14 : 0;
      if (!want || i + 2 + want + 1 > avail || c[2 + want] != 'Z') continue;
      std::string t(reinterpret_cast<const char*>(c + 2), want);
      if (!std::all_of(t.begin(), t.end(), [](char ch) { return std::isdigit(static_cast<unsigned char>(ch)); })) continue;
      if (want == 12) t = (std::atoi(t.substr(0, 2).c_str()) >= 50 ? "19" : "20") + t;
      times.push_back(t);
      i += 1 + want;
    }
    if (times.size() == 2) { p.certNotBefore = times[0]; p.certNotAfter = times[1]; }
    if (cns.size() >= 2) { p.certIssuer = cns[0]; p.certSubject = cns[1]; }
    else if (cns.size() == 1) p.certSubject = cns[0];
    p.certSelfSigned = cns.size() >= 2 && cns[0] == cns[1];
  }
  p.notes.push_back("  certificate chain " + num(chain) + " bytes; leaf " + num(clen) + " bytes" +
                    (fullLen > n ? " (continues in next segment)" : ""));
  if (cns.size() >= 2) {
    p.notes.push_back("  issuer CN: " + cns[0]);
    p.notes.push_back("  subject CN: " + cns[1]);
    p.summary = "Certificate  " + cns[1];
  } else if (cns.size() == 1) {
    p.notes.push_back("  CN: " + cns[0]);
    p.summary = "Certificate  " + cns[0];
  }
  p.certSans = sans;
  if (!sans.empty()) {
    std::string s;
    for (std::size_t i = 0; i < sans.size() && i < 12; ++i) s += sans[i] + " ";
    p.notes.push_back("  valid for: " + s + (sans.size() > 12 ? "..." : ""));
  }
}

}  // namespace

// looksTls checks for a plausible TLS record header.
bool looksTls(const u8* d, std::size_t n) {
  return n >= 5 && d[0] >= 20 && d[0] <= 23 && d[1] == 3 && d[2] <= 4 && be16(d + 3) <= 16645 + 256;
}

// Walks the handshake messages inside one (already decrypted, if need be) handshake record body.
void tlsHandshakeMessages(const u8* b, std::size_t avail, PacketInfo& p, bool first) {
  static const struct { unsigned t; const char* name; } hts[] = {
      {1, "ClientHello"}, {2, "ServerHello"}, {4, "NewSessionTicket"}, {5, "EndOfEarlyData"}, {8, "EncryptedExtensions"},
      {11, "Certificate"}, {12, "ServerKeyExchange"}, {13, "CertificateRequest"}, {14, "ServerHelloDone"},
      {15, "CertificateVerify"}, {16, "ClientKeyExchange"}, {20, "Finished"}, {24, "KeyUpdate"}};
  std::size_t hp = 0;
  while (hp + 4 <= avail) {
    unsigned ht = b[hp];
    std::size_t hl = (std::size_t(b[hp + 1]) << 16) | (std::size_t(b[hp + 2]) << 8) | b[hp + 3];
    const char* nm = nullptr;
    for (auto& h : hts) if (h.t == ht) nm = h.name;
    if (!nm) { p.notes.push_back("  handshake data (encrypted or unknown type)"); break; }
    std::size_t have = std::min(hl, avail - hp - 4);
    p.notes.push_back(std::string("  handshake: ") + nm);
    if (ht == 1) { p.summary = "ClientHello"; tlsClientHello(b + hp + 4, have, p); }
    else if (ht == 2) tlsServerHello(b + hp + 4, have, p);
    else if (ht == 11) tlsCertificate(b + hp + 4, have, hl, p);
    else if (first && hp == 0) p.summary = nm;
    hp += 4 + hl;
  }
}

// analyzeTls walks up to eight TLS records in one segment.
void analyzeTls(const u8* d, std::size_t n, PacketInfo& p) {
  static const char* rec[] = {"ChangeCipherSpec", "Alert", "Handshake", "Application Data (encrypted)"};
  p.proto = "TLS";
  std::size_t pos = 0;
  for (int recs = 0; recs < 8 && pos + 5 <= n; ++recs) {
    unsigned type = d[pos], rl = be16(d + pos + 3);
    if (type < 20 || type > 23 || d[pos + 1] != 3) break;
    std::size_t avail = std::min<std::size_t>(rl, n - pos - 5);
    const u8* b = d + pos + 5;
    p.notes.push_back("TLS record: " + std::string(rec[type - 20]) + "  " + tlsVersion(be16(d + pos + 1)) +
                      "  length " + num(rl));
    if (p.summary.empty() || recs == 0) p.summary = rec[type - 20];
    if (type == 22) tlsHandshakeMessages(b, avail, p, recs == 0);
    pos += 5 + rl;
  }
}

}  // namespace dissect
}  // namespace aperture
