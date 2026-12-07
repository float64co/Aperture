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

#include "parse/detectors.hpp"
#include "parse/format.hpp"
#include "parse/md5.hpp"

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
    notes.push_back("  Question: " + q);
  }
  std::string answers;
  unsigned parsed = 0;
  for (unsigned i = 0; i < an; ++i) {
    std::string name;
    if (!dnsName(m, n, off, name) || off + 10 > n) break;
    unsigned type = be16(m + off);
    std::uint32_t ttl = be32(m + off + 4);
    unsigned rdlen = be16(m + off + 8);
    off += 10;
    if (off + rdlen > n) break;
    std::string rd;
    if (type == 1 && rdlen == 4) rd = fmtV4(m + off);
    else if (type == 28 && rdlen == 16) rd = fmtV6(m + off);
    else if (type == 5 || type == 2 || type == 12) { std::size_t o = off; dnsName(m, n, o, rd); }
    else if (type == 15 && rdlen > 2) { std::size_t o = off + 2; std::string x; dnsName(m, n, o, x); rd = "pref " + num(be16(m + off)) + " " + x; }
    else if (type == 16) {
      for (std::size_t o = off; o < off + rdlen;) {
        std::size_t l = m[o++];
        if (o + l > off + rdlen) break;
        rd += std::string(reinterpret_cast<const char*>(m + o), l) + " ";
        o += l;
      }
    } else rd = "(" + num(rdlen) + " bytes)";
    if ((type == 1 && rdlen == 4) || (type == 28 && rdlen == 16)) p.dnsAnswers.push_back({name, rd});
    notes.push_back("  Answer: " + name + "  " + dnsType(type) + "  " + rd + "  ttl " + std::to_string(ttl) + "s");
    if (parsed++ == 0) answers = rd;
    off += rdlen;
  }

  bool mdns = p.sport == 5353 || p.dport == 5353;
  p.proto = mdns ? "mDNS" : "DNS";
  p.dnsRcode = qr ? static_cast<int>(rcode) : -1;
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

// ---- HTTP -----------------------------------------------------------------

// startsWith reports whether the bytes begin with the C string s.
bool startsWith(const u8* d, std::size_t n, const char* s) {
  std::size_t l = std::strlen(s);
  return n >= l && std::memcmp(d, s, l) == 0;
}

// looksHttp checks for a request method or status line.
bool looksHttp(const u8* d, std::size_t n) {
  static const char* pre[] = {"GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE ",
                              "HTTP/1.", "M-SEARCH ", "NOTIFY "};
  for (auto s : pre) if (startsWith(d, n, s)) return true;
  return false;
}

// analyzeHttp reads the start line and headers of a cleartext HTTP (or SSDP)
// message. Along the way it flags login URLs and session cookies and records
// Basic and Bearer credentials.
// Returns offset of the body (or n if headers continue past this segment).
std::size_t analyzeHttp(const u8* d, std::size_t n, PacketInfo& p, const char* name) {
  std::string s(reinterpret_cast<const char*>(d), std::min<std::size_t>(n, 8192));
  std::size_t end = s.find("\r\n\r\n");
  std::size_t hdrEnd = end == std::string::npos ? s.size() : end;
  bool resp = startsWith(d, n, "HTTP/");
  std::size_t pos = 0;
  int lineNo = 0, shown = 0;
  while (pos < hdrEnd) {
    std::size_t e = s.find("\r\n", pos);
    if (e == std::string::npos || e > hdrEnd) e = hdrEnd;
    std::string line = s.substr(pos, e - pos);
    pos = e + 2;
    if (lineNo++ == 0) {
      p.proto = name;
      p.summary = line;
      p.notes.push_back(std::string(name) + (resp ? " response" : " request") + " (cleartext!)");
      p.notes.push_back("  " + line);
      if (!resp) {  // does the request target look like a login page?
        std::string target = line.substr(0, line.rfind(' '));
        for (auto& ch : target) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
        for (const char* k : {"/login", "/signin", "/sign-in", "/logon", "/wp-login", "/session", "/auth", "/account/login", "/admin"})
          if (target.find(k) != std::string::npos) p.httpLogin = true;
      }
    } else {
      if (shown++ < 20) p.notes.push_back("  " + line);
      std::string low = line;
      for (auto& ch : low) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
      if (!resp && low.rfind("cookie: ", 0) == 0) {  // cookie names that look like a session
        for (std::size_t cp = 8; cp < low.size();) {
          std::size_t semi = low.find(';', cp), eq = low.find('=', cp);
          std::string nm = low.substr(cp, std::min(eq, semi == std::string::npos ? low.size() : semi) - cp);
          for (const char* k : {"sess", "sid", "token", "auth", "jwt", "login", "remember"})
            if (nm.find(k) != std::string::npos) p.httpSessionCookie = true;
          if (semi == std::string::npos) break;
          cp = semi + 1;
          while (cp < low.size() && low[cp] == ' ') ++cp;
        }
      }
      for (const char* h : {"authorization: ", "proxy-authorization: "}) {
        std::size_t hl = std::strlen(h);
        if (low.rfind(h, 0) != 0) continue;
        std::string val = line.substr(hl);
        if (low.compare(hl, 6, "basic ") == 0) {
          std::string dec;
          if (base64Decode(val.substr(6), dec)) p.credentials.push_back({"HTTP Basic auth", dec});
        } else if (low.compare(hl, 7, "bearer ") == 0) {
          p.credentials.push_back({"HTTP bearer token", val.substr(7, 60)});
        }
      }
    }
  }
  if (end == std::string::npos) p.notes.push_back("  (headers continue in a later segment)");
  return end == std::string::npos ? n : end + 4;
}

// ---- IRC ------------------------------------------------------------------

// IrcLine is one IRC message split into its optional ":prefix", the command and
// the rest.
struct IrcLine {
  std::string prefix, cmd, params;
};

// parseIrcLine splits a line and accepts it only if the command is a numeric
// reply or a known verb. Being strict avoids calling every text protocol IRC.
bool parseIrcLine(const std::string& line0, IrcLine& out) {
  std::string line = line0;
  if (!line.empty() && line[0] == '@') {  // IRCv3 message tags
    std::size_t sp = line.find(' ');
    if (sp == std::string::npos) return false;
    line = line.substr(sp + 1);
  }
  static const char* known[] = {
      "NICK", "USER", "PASS", "JOIN", "PART", "PRIVMSG", "NOTICE", "PING", "PONG", "QUIT", "MODE", "TOPIC",
      "KICK", "INVITE", "WHO", "WHOIS", "WHOWAS", "LIST", "NAMES", "CAP", "AUTHENTICATE", "ERROR", "AWAY",
      "OPER", "KILL", "USERHOST", "ISON", "MOTD", "LUSERS", "VERSION", "STATS", "TIME", "NICKSERV", "CHANSERV"};
  std::size_t pos = 0;
  out = {};
  if (!line.empty() && line[0] == ':') {
    std::size_t sp = line.find(' ');
    if (sp == std::string::npos || sp < 2) return false;
    out.prefix = line.substr(1, sp - 1);
    pos = sp + 1;
  }
  std::size_t sp = line.find(' ', pos);
  out.cmd = line.substr(pos, sp == std::string::npos ? std::string::npos : sp - pos);
  if (sp != std::string::npos) out.params = line.substr(sp + 1);
  if (out.cmd.size() == 3 && std::isdigit(static_cast<unsigned char>(out.cmd[0])) &&
      std::isdigit(static_cast<unsigned char>(out.cmd[1])) && std::isdigit(static_cast<unsigned char>(out.cmd[2])))
    return true;
  for (auto k : known) if (out.cmd == k) return true;
  return false;
}

// ircNumeric explains the common three-digit server replies.
std::string ircNumeric(const std::string& c) {
  static const struct { const char* n; const char* d; } t[] = {
      {"001", "welcome: registration complete"}, {"002", "server host/version info"}, {"003", "server creation date"},
      {"004", "server capabilities"}, {"005", "server feature list"}, {"251", "user statistics"},
      {"315", "end of WHO list"}, {"322", "channel list entry"}, {"323", "end of channel list"},
      {"332", "channel topic"}, {"353", "channel member list (NAMES)"}, {"366", "end of NAMES list"},
      {"372", "message of the day"}, {"375", "start of MOTD"}, {"376", "end of MOTD"},
      {"401", "no such nick/channel"}, {"403", "no such channel"}, {"421", "unknown command"},
      {"433", "nickname already in use"}, {"451", "not registered yet"}, {"464", "password incorrect"},
      {"473", "cannot join (invite only)"}, {"474", "cannot join (banned)"}, {"475", "cannot join (bad key)"}};
  for (auto& e : t) if (c == e.n) return e.d;
  return "numeric reply";
}

// upper returns an ASCII upper-cased copy.
std::string upper(std::string s) {
  for (auto& c : s) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
  return s;
}

// nickOf extracts the nickname from a "nick!user@host" prefix.
std::string nickOf(const std::string& prefix) { return prefix.substr(0, prefix.find('!')); }

// Every non-empty line must parse as IRC, otherwise this is not IRC.
bool analyzeIrc(const u8* d, std::size_t n, PacketInfo& p) {
  if (n < 5) return false;
  std::string s(reinterpret_cast<const char*>(d), std::min<std::size_t>(n, 4096));
  std::vector<IrcLine> lines;
  std::size_t pos = 0;
  while (pos < s.size()) {
    std::size_t e = s.find('\n', pos);
    std::string line = s.substr(pos, e == std::string::npos ? std::string::npos : e - pos);
    pos = e == std::string::npos ? s.size() : e + 1;
    if (!line.empty() && line.back() == '\r') line.pop_back();
    if (line.empty()) continue;
    IrcLine l;
    if (!parseIrcLine(line, l)) return false;
    lines.push_back(l);
  }
  if (lines.empty()) return false;

  p.proto = "IRC";
  p.notes.push_back("IRC " + std::to_string(lines.size()) + " message(s) (cleartext!)");
  bool server = !lines[0].prefix.empty();
  p.notes.push_back(server ? "  looks like server -> client" : "  looks like client -> server");
  int shown = 0;
  for (auto& l : lines) {
    if (shown++ >= 15) { p.notes.push_back("  ... " + std::to_string(lines.size() - 15) + " more"); break; }
    std::string who = l.prefix.empty() ? "" : nickOf(l.prefix);
    std::size_t colon = l.params.find(" :");
    std::string target = l.params.substr(0, colon);
    std::string text = colon == std::string::npos ? (l.params.rfind(':', 0) == 0 ? l.params.substr(1) : "") : l.params.substr(colon + 2);
    std::string d;
    if (l.cmd == "PRIVMSG" || l.cmd == "NOTICE") {
      bool chan = !target.empty() && (target[0] == '#' || target[0] == '&');
      if (!chan && upper(text).rfind("IDENTIFY ", 0) == 0) p.credentials.push_back({"IRC NickServ IDENTIFY", text.substr(9)});
      d = (who.empty() ? "" : who + " ") + (l.cmd == "NOTICE" ? "notice" : chan ? "says" : "private message") + " -> " + target + ": " + text;
    } else if (l.cmd == "JOIN") d = (who.empty() ? "" : who + " ") + "joins " + (text.empty() ? l.params : text);
    else if (l.cmd == "PART") d = (who.empty() ? "" : who + " ") + "leaves " + target;
    else if (l.cmd == "QUIT") d = (who.empty() ? "" : who + " ") + "quits: " + text;
    else if (l.cmd == "NICK") d = (who.empty() ? "" : who + " ") + "nickname -> " + (text.empty() ? l.params : text);
    else if (l.cmd == "USER") d = "registers username: " + l.params;
    else if (l.cmd == "PASS") { d = "PASSWORD SENT IN CLEARTEXT: " + l.params; p.credentials.push_back({"IRC server password", l.params}); }
    else if (l.cmd == "PING" || l.cmd == "PONG") d = "keepalive token " + (text.empty() ? l.params : text);
    else if (l.cmd == "TOPIC") d = "topic of " + target + ": " + text;
    else if (l.cmd == "MODE") d = "mode change: " + l.params;
    else if (l.cmd == "KICK") d = "kick: " + l.params;
    else if (l.cmd.size() == 3 && std::isdigit(static_cast<unsigned char>(l.cmd[0]))) d = l.cmd + " " + ircNumeric(l.cmd) + ": " + (text.empty() ? l.params : text);
    else d = l.params;
    p.notes.push_back("  " + l.cmd + "  " + d);
  }
  p.summary = lines[0].cmd + " " + lines[0].params;
  if (lines.size() > 1) p.summary += "  (+" + std::to_string(lines.size() - 1) + " more)";
  return true;
}

// ---- TLS ------------------------------------------------------------------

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

// looksTls checks for a plausible TLS record header.
bool looksTls(const u8* d, std::size_t n) {
  return n >= 5 && d[0] >= 20 && d[0] <= 23 && d[1] == 3 && d[2] <= 4 && be16(d + 3) <= 16645 + 256;
}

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

// Looks for password-ish fields in url-encoded form bodies / query strings.
void scanFormCreds(const std::string& body, PacketInfo& p) {
  static const char* sensitive[] = {"password", "passwd", "pwd", "pass", "secret", "token", "apikey", "api_key", "pin"};
  static const char* identity[] = {"user", "username", "login", "email", "uname"};
  std::size_t pos = 0;
  std::string user;
  while (pos < body.size()) {
    std::size_t amp = body.find('&', pos);
    std::string pair = body.substr(pos, amp == std::string::npos ? std::string::npos : amp - pos);
    pos = amp == std::string::npos ? body.size() : amp + 1;
    std::size_t eq = pair.find('=');
    if (eq == std::string::npos || eq == 0 || eq > 40) continue;
    std::string key = urlDecode(pair.substr(0, eq)), val = urlDecode(pair.substr(eq + 1));
    for (auto& ch : key) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    for (auto k : identity) if (key == k && user.empty()) user = val;
    for (auto k : sensitive)
      if (key == k && !val.empty()) {
        p.credentials.push_back({"HTTP form field '" + key + "'", (user.empty() ? "" : user + " / ") + val});
        break;
      }
  }
}

// ---- DHCP -----------------------------------------------------------------

// analyzeDhcp decodes a DHCP message (recognised by its magic cookie) and the
// options that say who is asking for what.
bool analyzeDhcp(const u8* d, std::size_t n, PacketInfo& p) {
  if (n < 241 || d[236] != 0x63 || d[237] != 0x82 || d[238] != 0x53 || d[239] != 0x63) return false;
  static const char* types[] = {"?", "Discover", "Offer", "Request", "Decline", "ACK", "NAK", "Release", "Inform"};
  p.proto = "DHCP";
  std::string type = "?";
  p.notes.push_back(std::string("DHCP ") + (d[0] == 1 ? "client -> server" : "server -> client") +
                    "  client MAC " + fmtMac(d + 28));
  if (be32(d + 16)) p.notes.push_back("  offered/assigned address: " + fmtV4(d + 16));
  for (std::size_t o = 240; o < n && d[o] != 255;) {
    if (d[o] == 0) { ++o; continue; }
    if (o + 2 > n || o + 2 + d[o + 1] > n) break;
    unsigned code = d[o], l = d[o + 1];
    const u8* v = d + o + 2;
    if (code == 53 && l == 1) { type = v[0] <= 8 ? types[v[0]] : "?"; p.notes.push_back("  message type: " + type); }
    else if (code == 12) p.notes.push_back("  hostname: " + std::string(reinterpret_cast<const char*>(v), l));
    else if (code == 50 && l == 4) p.notes.push_back("  requested address: " + fmtV4(v));
    else if (code == 54 && l == 4) p.notes.push_back("  server id: " + fmtV4(v));
    else if (code == 51 && l == 4) p.notes.push_back("  lease time: " + std::to_string(be32(v)) + "s");
    else if (code == 3 && l >= 4) p.notes.push_back("  router: " + fmtV4(v));
    else if (code == 6 && l >= 4) p.notes.push_back("  DNS server: " + fmtV4(v));
    o += 2 + l;
  }
  p.summary = "DHCP " + type;
  return true;
}

// ---- text extraction ------------------------------------------------------

// extractStrings collects runs of printable text, like strings(1), skipping runs
// with too few letters to mean anything.
void extractStrings(const u8* d, std::size_t n, PacketInfo& p) {
  const std::size_t kMin = 5, kMaxStrings = 100, kMaxLen = 600;
  std::string run;
  auto flush = [&] {
    if (run.size() >= kMin && p.strings.size() < kMaxStrings) {
      int letters = 0;
      for (char ch : run) letters += std::isalpha(static_cast<unsigned char>(ch)) ? 1 : 0;
      if (letters >= 3) p.strings.push_back(run.size() > kMaxLen ? run.substr(0, kMaxLen) + "..." : run);
    }
    run.clear();
  };
  for (std::size_t i = 0; i < n; ++i) {
    u8 c = d[i];
    if ((c >= 0x20 && c < 0x7f) || c == '\t') run += static_cast<char>(c);
    else flush();
  }
  flush();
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

}  // namespace

// analyze adds the notes common to all packets, then looks inside the payload.
void analyze(const u8* f, std::size_t n, std::size_t wireLen, PacketInfo& p) {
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
  }

  if (p.payloadLen == 0 || p.payloadOff + p.payloadLen > n) return;
  analyzePayload(f + p.payloadOff, p.payloadLen, p);
}

// The next three functions expose internal helpers to the decryption and
// HTTP-reassembly code, which find these structures outside single packets.
void analyzeTlsHandshake(const u8* body, std::size_t n, PacketInfo& p) { tlsHandshakeMessages(body, n, p, true); }

std::string classifyAddress(const std::string& ip) { return classify(ip); }

void scanFormCredentials(const std::string& body, PacketInfo& p) { scanFormCreds(body, p); }

// analyzePayload identifies the application protocol of one payload.
//
// The order of the tests matters: port-specific binary protocols first, then
// those recognisable from their first bytes, and the looser text and TLS checks
// last.
void analyzePayload(const u8* pl, std::size_t pn, PacketInfo& p) {
  if (pn == 0) return;
  std::size_t textOff = 0;
  bool wantStrings = true;

  std::size_t printable = 0;
  for (std::size_t i = 0; i < pn; ++i) printable += (pl[i] >= 0x20 && pl[i] < 0x7f) || pl[i] == '\r' || pl[i] == '\n' || pl[i] == '\t';
  p.notes.push_back("Payload: " + num(pn) + " bytes, " + num(printable * 100 / pn) + "% printable");

  bool dnsPort = p.hasPorts && (p.sport == 53 || p.dport == 53 || p.sport == 5353 || p.dport == 5353 || p.sport == 5355 || p.dport == 5355);
  if (p.ipProto == 17 && dnsPort && analyzeDns(pl, pn, p)) {
    wantStrings = false;
  } else if (p.ipProto == 17 && (p.sport == 67 || p.sport == 68) && analyzeDhcp(pl, pn, p)) {
    wantStrings = false;
  } else if (p.ipProto == 17 && (p.sport == 1900 || p.dport == 1900) && looksHttp(pl, pn)) {
    textOff = analyzeHttp(pl, pn, p, "SSDP");
  } else if (p.ipProto == 17 && analyzeNtp(pl, pn, p)) {
    wantStrings = false;
  } else if (p.ipProto == 17 && analyzeQuic(pl, pn, p)) {
    wantStrings = false;
  } else if (p.ipProto == 6 && looksHttp(pl, pn)) {
    textOff = analyzeHttp(pl, pn, p, "HTTP");
    if (startsWith(pl, pn, "HTTP/") && textOff < pn) {  // a password field in a page served over HTTP
      std::string body(reinterpret_cast<const char*>(pl + textOff), std::min<std::size_t>(pn - textOff, 8192));
      for (auto& ch : body) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
      if (body.find("type=\"password\"") != std::string::npos || body.find("type='password'") != std::string::npos || body.find("type=password") != std::string::npos)
        p.httpPasswordForm = true;
    }
    if (!startsWith(pl, pn, "HTTP/") && textOff < pn)
      scanFormCreds(std::string(reinterpret_cast<const char*>(pl + textOff), std::min<std::size_t>(pn - textOff, 4096)), p);
    // query-string secrets, e.g. GET /login?user=a&password=b
    std::size_t q = p.summary.find('?');
    if (q != std::string::npos) {
      std::size_t sp = p.summary.find(' ', q);
      scanFormCreds(p.summary.substr(q + 1, sp == std::string::npos ? std::string::npos : sp - q - 1), p);
    }
  } else if (p.ipProto == 6 && startsWith(pl, pn, "SSH-")) {
    std::string banner(reinterpret_cast<const char*>(pl), std::min<std::size_t>(pn, 255));
    banner = banner.substr(0, banner.find_first_of("\r\n"));
    p.proto = "SSH";
    p.summary = banner;
    p.notes.push_back("SSH version banner: " + banner);
    wantStrings = false;
  } else if (p.ipProto == 6 && analyzeHttp2(pl, pn, p)) {
    wantStrings = false;
  } else if (p.ipProto == 6 && analyzeSmb(pl, pn, p)) {
    wantStrings = false;
  } else if (p.ipProto == 6 && analyzeMqtt(pl, pn, p)) {
    wantStrings = false;
  } else if (p.ipProto == 6 && analyzeLineProto(pl, pn, p)) {
    wantStrings = false;
  } else if (p.ipProto == 6 && analyzeIrc(pl, pn, p)) {
    wantStrings = false;  // the messages are already spelled out in the notes
  } else if (p.ipProto == 6 && looksTls(pl, pn)) {
    analyzeTls(pl, pn, p);
    if (pl[0] == 23) {
      p.notes.push_back("Encrypted application data: no readable text");
      wantStrings = false;
    }
  } else if (p.ipProto == 6 && printable * 100 / pn < 30 && pn > 64) {
    p.notes.push_back("Mostly binary: likely encrypted or compressed");
  }

  if (wantStrings && textOff < pn) extractStrings(pl + textOff, pn - textOff, p);
  for (auto& c : p.credentials) p.notes.push_back("!! CLEARTEXT CREDENTIAL (" + c.kind + "): " + c.detail);
}

}  // namespace aperture
