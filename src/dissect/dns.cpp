// (C) Float64 2016 MIT license

// DNS and mDNS.

#include <string>
#include <vector>

#include "dissect/common.hpp"
#include "dissect/dissectors.hpp"

namespace aperture {
namespace dissect {
namespace {

// ---- DNS ------------------------------------------------------------------

// dnsName reads a possibly compressed DNS name starting at off, and advances off
// past it in the original position.
//
// Compression pointers can point anywhere, including at themselves, so the
// number of jumps is limited.
bool dnsName(const u8* m, std::size_t n, std::size_t& off, std::string& out) {
  out.clear();
  std::size_t pos = off;
  bool jumped = false;
  int hops = 0;
  for (;;) {
    if (pos >= n) return false;
    u8 l = m[pos];
    if (l == 0) {
      ++pos;
      if (!jumped) off = pos;
      if (out.empty()) out = ".";
      return true;
    }
    if ((l & 0xc0) == 0xc0) {
      if (pos + 1 >= n) return false;
      std::size_t ptr = (std::size_t(l & 0x3f) << 8) | m[pos + 1];
      if (!jumped) off = pos + 2;
      jumped = true;
      if (++hops > 16 || ptr >= n) return false;
      pos = ptr;
      continue;
    }
    if (l & 0xc0) return false;
    if (pos + 1 + l > n) return false;
    if (!out.empty()) out += '.';
    out.append(reinterpret_cast<const char*>(m + pos + 1), l);
    pos += 1 + l;
  }
}

// dnsType names a DNS record type.
std::string dnsType(unsigned t) {
  switch (t) {
    case 1: return "A"; case 2: return "NS"; case 5: return "CNAME"; case 6: return "SOA";
    case 12: return "PTR"; case 15: return "MX"; case 16: return "TXT"; case 28: return "AAAA";
    case 33: return "SRV"; case 41: return "OPT"; case 43: return "DS"; case 46: return "RRSIG";
    case 48: return "DNSKEY"; case 65: return "HTTPS"; case 255: return "ANY";
    default: return "TYPE" + num(t);
  }
}

}  // namespace

// analyzeDns decodes a DNS or mDNS message. A and AAAA answers are kept so that
// the UI can later show hostnames instead of addresses. Implausible record
// counts mean this is not DNS after all.
bool analyzeDns(const u8* m, std::size_t n, PacketInfo& p) {
  if (n < 12) return false;
  unsigned id = be16(m), flags = be16(m + 2), qd = be16(m + 4), an = be16(m + 6), ns = be16(m + 8),
           ar = be16(m + 10);
  if (qd > 16 || an > 64 || (qd == 0 && an == 0)) return false;
  bool qr = flags & 0x8000;
  unsigned rcode = flags & 0xf, opcode = (flags >> 11) & 0xf;
  static const char* rc[] = {"NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED"};

  std::size_t off = 12;
  std::vector<std::string> notes;
  std::string firstQ;
  for (unsigned i = 0; i < qd; ++i) {
    std::string name;
    if (!dnsName(m, n, off, name) || off + 4 > n) return false;
    std::string q = name + "  " + dnsType(be16(m + off));
    off += 4;
    if (i == 0) { firstQ = q; p.dnsName = name; }
    field(p, "dns.qname", name);
    field(p, "dns.qtype", dnsType(be16(m + off - 4)));
    notes.push_back("  Question: " + q);
  }
  std::string answers;
  unsigned parsed = 0;
  // Answers, then the authority and additional sections.
  const unsigned total = an + std::min(ns, 32u) + std::min(ar, 32u);
  for (unsigned i = 0; i < total; ++i) {
    const char* section = i < an ? "Answer" : i < an + std::min(ns, 32u) ? "Authority" : "Additional";
    std::string name;
    if (!dnsName(m, n, off, name) || off + 10 > n) break;
    unsigned type = be16(m + off);
    std::uint32_t ttl = be32(m + off + 4);
    unsigned rdlen = be16(m + off + 8);
    off += 10;
    if (off + rdlen > n) break;
    if (type == 41) { off += rdlen; continue; }  // EDNS options, not a record
    std::string rd;
    if (type == 1 && rdlen == 4) rd = fmtV4(m + off);
    else if (type == 28 && rdlen == 16) rd = fmtV6(m + off);
    else if (type == 5 || type == 2 || type == 12) { std::size_t o = off; dnsName(m, n, o, rd); }
    else if (type == 15 && rdlen > 2) { std::size_t o = off + 2; std::string x; dnsName(m, n, o, x); rd = "pref " + num(be16(m + off)) + " " + x; }
    else if (type == 33 && rdlen > 6) { std::size_t o = off + 6; std::string x; dnsName(m, n, o, x); rd = x + ":" + num(be16(m + off + 4)) + " priority " + num(be16(m + off)); }
    else if (type == 6) {
      std::size_t o = off;
      std::string primary, mail;
      if (dnsName(m, n, o, primary) && dnsName(m, n, o, mail) && o + 4 <= n) rd = primary + " " + mail + " serial " + num(be32(m + o));
    } else if (type == 16) {
      for (std::size_t o = off; o < off + rdlen;) {
        std::size_t l = m[o++];
        if (o + l > off + rdlen) break;
        rd += std::string(reinterpret_cast<const char*>(m + o), l) + " ";
        o += l;
      }
    } else rd = "(" + num(rdlen) + " bytes)";
    if (i < an && ((type == 1 && rdlen == 4) || (type == 28 && rdlen == 16))) p.dnsAnswers.push_back({name, rd});
    notes.push_back("  " + std::string(section) + ": " + name + "  " + dnsType(type) + "  " + rd + "  ttl " + std::to_string(ttl) + "s");
    if (i < an) {
      field(p, "dns.answer", rd);
      if (parsed++ == 0) answers = rd;
    }
    off += rdlen;
  }

  bool mdns = p.sport == 5353 || p.dport == 5353;
  p.proto = mdns ? "mDNS" : "DNS";
  p.dnsRcode = qr ? static_cast<int>(rcode) : -1;
  field(p, "dns.id", id);
  if (qr) field(p, "dns.rcode", rcode);
  p.notes.push_back(std::string(mdns ? "mDNS " : "DNS ") + (qr ? "response" : "query") + "  id 0x" + hex(id, 4) +
                    "  opcode " + num(opcode) + (qr ? std::string("  rcode ") + (rcode < 6 ? rc[rcode] : num(rcode).c_str()) : ""));
  p.notes.push_back("  counts: " + num(qd) + " question, " + num(an) + " answer, " + num(ns) + " authority, " + num(ar) + " additional");
  if (flags & 0x0100 && !qr) p.notes.push_back("  recursion desired");
  if (qr && (flags & 0x0080)) p.notes.push_back("  recursion available");
  if (qr && (flags & 0x0400)) p.notes.push_back("  authoritative answer");
  if (qr && (flags & 0x0200)) p.notes.push_back("  TRUNCATED: retry over TCP");
  p.notes.insert(p.notes.end(), notes.begin(), notes.end());
  p.summary = std::string(qr ? "Response " : "Query ") + firstQ;
  if (qr) p.summary += rcode < 6 && rcode != 0 ? std::string(" -> ") + rc[rcode] : (answers.empty() ? "" : " -> " + answers);
  return true;
}

}  // namespace dissect
}  // namespace aperture
