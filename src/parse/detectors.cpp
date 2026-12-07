// (C) Float64 2016 MIT license

// Implementations of the protocol recognisers declared in detectors.hpp.
//
// All of them follow the same contract: return false without touching p if the
// payload is not theirs; otherwise set proto, summary and notes, and return true.
// Every length taken from the wire is checked before it is used.

#include "parse/detectors.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>

#include "parse/format.hpp"

namespace aperture {
namespace {

using namespace fmt;

// num is shorthand for std::to_string in the string building below.
std::string num(unsigned long v) { return std::to_string(v); }

// upper returns an ASCII upper-cased copy, for case-insensitive commands.
std::string upper(std::string s) {
  for (auto& c : s) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
  return s;
}

}  // namespace

// ---- QUIC -----------------------------------------------------------------

// analyzeQuic recognises QUIC on UDP port 443.
//
// A long header (high bit set) is used during the handshake and carries the
// version and connection ids. A short header means established, encrypted data,
// about which nothing more can be said.
bool analyzeQuic(const u8* d, std::size_t n, PacketInfo& p) {
  if (p.ipProto != 17 || (p.sport != 443 && p.dport != 443) || n < 6) return false;
  if (d[0] & 0x80) {  // long header
    std::uint32_t ver = be32(d + 1);
    unsigned dcl = d[5];
    if (6 + dcl + 1 > n) return false;
    unsigned scl = d[6 + dcl];
    std::string vname = ver == 0 ? "version negotiation" : ver == 1 ? "v1 (RFC 9000)" : ver == 0x6b3343cf ? "v2 (RFC 9369)"
                        : (ver >> 8) == 0xff0000 ? "draft-" + num(ver & 0xff) : "0x" + hex(ver, 8);
    static const char* t1[] = {"Initial", "0-RTT", "Handshake", "Retry"};
    std::string type = ver == 0 ? "Version Negotiation" : t1[(d[0] >> 4) & 3];
    p.proto = "QUIC";
    p.summary = type + "  " + vname;
    p.notes.push_back("QUIC long header: " + type + ", version " + vname);
    p.notes.push_back("  destination conn id " + num(dcl) + " bytes, source conn id " + num(scl) + " bytes");
    if (type == "Initial")
      p.notes.push_back("  HTTP/3 likely. SNI is inside the encrypted Initial; not shown");
    return true;
  }
  if ((d[0] & 0xc0) == 0x40) {
    p.proto = "QUIC";
    p.summary = "short header (encrypted 1-RTT data)";
    p.notes.push_back("QUIC short header: encrypted application data (HTTP/3 most likely)");
    return true;
  }
  return false;
}

// ---- NTP ------------------------------------------------------------------

// analyzeNtp decodes the fixed NTP header: version, mode, stratum and the
// reference clock id.
bool analyzeNtp(const u8* d, std::size_t n, PacketInfo& p) {
  if (p.ipProto != 17 || (p.sport != 123 && p.dport != 123) || n < 48) return false;
  unsigned li = d[0] >> 6, vn = (d[0] >> 3) & 7, mode = d[0] & 7;
  if (vn < 1 || vn > 4 || mode == 0 || mode == 6 || mode == 7) return false;
  static const char* modes[] = {"?", "symmetric active", "symmetric passive", "client", "server", "broadcast"};
  p.proto = "NTP";
  std::string refid;
  if (d[1] <= 1) refid = std::string(reinterpret_cast<const char*>(d + 12), 4);
  else refid = fmtV4(d + 12);
  p.notes.push_back(std::string("NTP v") + num(vn) + " " + modes[mode] + "  stratum " + num(d[1]));
  p.notes.push_back("  reference id " + refid + (li == 3 ? "  clock NOT synchronized" : ""));
  p.summary = std::string(modes[mode]) + " v" + num(vn) + " stratum " + num(d[1]);
  return true;
}

// ---- HTTP/2 ---------------------------------------------------------------

// analyzeHttp2 recognises the cleartext (h2c) connection preface and lists the
// frames that follow it. HTTP/2 inside TLS is handled by app/ after decryption.
bool analyzeHttp2(const u8* d, std::size_t n, PacketInfo& p) {
  static const char pre[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
  const std::size_t pl = sizeof pre - 1;
  if (p.ipProto != 6 || n < pl || std::memcmp(d, pre, pl) != 0) return false;
  static const char* names[] = {"DATA", "HEADERS", "PRIORITY", "RST_STREAM", "SETTINGS", "PUSH_PROMISE",
                                "PING", "GOAWAY", "WINDOW_UPDATE", "CONTINUATION"};
  p.proto = "HTTP2";
  p.summary = "connection preface (cleartext h2c)";
  p.notes.push_back("HTTP/2 client connection preface (cleartext h2c)");
  std::size_t pos = pl;
  std::string frames;
  for (int i = 0; i < 12 && pos + 9 <= n; ++i) {
    unsigned len = (unsigned(d[pos]) << 16) | (unsigned(d[pos + 1]) << 8) | d[pos + 2];
    unsigned t = d[pos + 3];
    frames += std::string(t < 10 ? names[t] : "?") + "(" + num(len) + "B, stream " + num(be32(d + pos + 5) & 0x7fffffff) + ")  ";
    pos += 9 + len;
  }
  if (!frames.empty()) p.notes.push_back("  frames: " + frames);
  p.notes.push_back("  header names/values are HPACK-compressed; not decoded");
  return true;
}

// ---- SMB ------------------------------------------------------------------

// analyzeSmb names the SMB command. SMB2 and later start with 0xFE "SMB"; the
// obsolete SMB1 starts with 0xFF "SMB".
bool analyzeSmb(const u8* d, std::size_t n, PacketInfo& p) {
  if (p.ipProto != 6 || (p.sport != 445 && p.dport != 445 && p.sport != 139 && p.dport != 139) || n < 8) return false;
  if (d[0] != 0 || !(d[5] == 'S' && d[6] == 'M' && d[7] == 'B') || !(d[4] == 0xff || d[4] == 0xfe)) return false;
  p.proto = "SMB";
  if (d[4] == 0xfe) {
    static const char* cmds[] = {"NEGOTIATE", "SESSION_SETUP", "LOGOFF", "TREE_CONNECT", "TREE_DISCONNECT", "CREATE",
                                 "CLOSE", "FLUSH", "READ", "WRITE", "LOCK", "IOCTL", "CANCEL", "ECHO",
                                 "QUERY_DIRECTORY", "CHANGE_NOTIFY", "QUERY_INFO", "SET_INFO", "OPLOCK_BREAK"};
    if (n < 4 + 24) { p.summary = "SMB2 (truncated)"; return true; }
    unsigned cmd = d[4 + 12] | (unsigned(d[4 + 13]) << 8);
    bool resp = d[4 + 16] & 1;
    std::string name = cmd < 19 ? cmds[cmd] : "cmd " + num(cmd);
    p.summary = "SMB2 " + name + (resp ? " response" : " request");
    p.notes.push_back("SMB2 " + name + (resp ? " response" : " request"));
    if (cmd == 1 && !resp) p.notes.push_back("  authentication exchange (NTLM/Kerberos tokens inside)");
  } else {
    p.summary = "SMB1 command 0x" + hex(d[8], 2);
    p.notes.push_back("SMB1 command 0x" + hex(d[8], 2) + "  (legacy, insecure dialect)");
  }
  return true;
}

// ---- MQTT -----------------------------------------------------------------

// analyzeMqtt decodes the MQTT control packet type and, for CONNECT, PUBLISH and
// (UN)SUBSCRIBE, the interesting strings. A CONNECT with a username is recorded
// as a cleartext credential.
bool analyzeMqtt(const u8* d, std::size_t n, PacketInfo& p) {
  if (p.ipProto != 6 || (p.sport != 1883 && p.dport != 1883) || n < 2) return false;
  unsigned type = d[0] >> 4;
  if (type < 1 || type > 14) return false;
  static const char* names[] = {"?", "CONNECT", "CONNACK", "PUBLISH", "PUBACK", "PUBREC", "PUBREL", "PUBCOMP",
                                "SUBSCRIBE", "SUBACK", "UNSUBSCRIBE", "UNSUBACK", "PINGREQ", "PINGRESP", "DISCONNECT"};
  std::size_t pos = 1, rem = 0;
  int shift = 0;
  for (;;) {
    if (pos >= n || shift > 21) return false;
    u8 b = d[pos++];
    rem |= std::size_t(b & 0x7f) << shift;
    shift += 7;
    if (!(b & 0x80)) break;
  }
  p.proto = "MQTT";
  p.summary = names[type];
  p.notes.push_back(std::string("MQTT ") + names[type] + "  remaining length " + num(rem));
  auto str = [&](std::size_t& o, std::string& out) {
    if (o + 2 > n) return false;
    std::size_t l = be16(d + o);
    if (o + 2 + l > n) return false;
    out.assign(reinterpret_cast<const char*>(d + o + 2), l);
    o += 2 + l;
    return true;
  };
  std::size_t o = pos;
  if (type == 1) {
    std::string proto, cid;
    if (!str(o, proto) || o + 4 > n) return true;
    unsigned level = d[o], flags = d[o + 1];
    o += 4;
    p.notes.push_back("  protocol " + proto + " level " + num(level));
    if (!str(o, cid)) return true;
    p.notes.push_back("  client id: " + cid);
    std::string tmp, user, pass;
    if ((flags & 0x04) && (!str(o, tmp) || !str(o, tmp))) return true;  // will topic + message
    if (flags & 0x80) { if (!str(o, user)) return true; p.notes.push_back("  username: " + user); }
    if (flags & 0x40) { if (!str(o, pass)) return true; p.notes.push_back("  password sent in cleartext"); }
    if (flags & 0x80) p.credentials.push_back({"MQTT login", user + (flags & 0x40 ? ":" + pass : "")});
  } else if (type == 3) {
    std::string topic;
    if (str(o, topic)) {
      p.notes.push_back("  topic: " + topic);
      p.summary = "PUBLISH " + topic;
      unsigned qos = (d[0] >> 1) & 3;
      if (qos) o += 2;
      if (o < n) {
        std::string payload(reinterpret_cast<const char*>(d + o), std::min<std::size_t>(n - o, 200));
        bool text = std::all_of(payload.begin(), payload.end(), [](char c) { return c >= 0x20 && c < 0x7f; });
        if (text) p.notes.push_back("  payload: " + payload);
        else p.notes.push_back("  payload: " + num(n - o) + " binary bytes");
      }
    }
  } else if (type == 8 || type == 10) {
    o += 2;
    std::string topic;
    if (str(o, topic)) { p.notes.push_back("  topic filter: " + topic); p.summary += " " + topic; }
  }
  return true;
}

// ---- Line protocols: FTP / POP3 / SMTP / IMAP / Telnet ---------------------

// analyzeLineProto handles the old text protocols, picked by well-known port.
//
// These send everything, passwords included, in the clear, so besides showing
// the lines it pulls out login commands as credentials.
bool analyzeLineProto(const u8* d, std::size_t n, PacketInfo& p) {
  if (p.ipProto != 6 || n == 0) return false;
  auto isPort = [&](unsigned x) { return p.sport == x || p.dport == x; };
  const char* name = nullptr;
  unsigned wk = 0;
  if (isPort(21)) { name = "FTP"; wk = 21; }
  else if (isPort(110)) { name = "POP3"; wk = 110; }
  else if (isPort(25)) { name = "SMTP"; wk = 25; }
  else if (isPort(587)) { name = "SMTP"; wk = 587; }
  else if (isPort(143)) { name = "IMAP"; wk = 143; }
  else if (isPort(23)) { name = "Telnet"; wk = 23; }
  else return false;
  const bool toServer = p.dport == wk;

  // Strip telnet option negotiation (IAC sequences) so only visible text remains.
  std::string text;
  bool negotiation = false;
  for (std::size_t i = 0; i < n; ++i) {
    if (d[i] == 0xff && wk == 23) {
      negotiation = true;
      if (i + 1 < n && d[i + 1] >= 0xfb && d[i + 1] <= 0xfe) i += 2;
      else if (i + 1 < n && d[i + 1] == 0xfa) { while (i + 1 < n && !(d[i] == 0xff && d[i + 1] == 0xf0)) ++i; ++i; }
      else ++i;
      continue;
    }
    text += static_cast<char>(d[i]);
  }
  std::size_t printable = 0;
  for (unsigned char c : text) printable += (c >= 0x20 && c < 0x7f) || c == '\r' || c == '\n' || c == '\t' || c == 0;
  if (!text.empty() && printable * 100 / text.size() < 85) return false;

  p.proto = name;
  std::vector<std::string> lines;
  for (std::size_t pos = 0; pos < text.size();) {
    std::size_t e = text.find('\n', pos);
    std::string l = text.substr(pos, e == std::string::npos ? std::string::npos : e - pos);
    pos = e == std::string::npos ? text.size() : e + 1;
    if (!l.empty() && l.back() == '\r') l.pop_back();
    if (!l.empty()) lines.push_back(l);
  }
  p.notes.push_back(std::string(name) + " (cleartext!) " + (toServer ? "client -> server" : "server -> client") +
                    ", " + num(lines.size()) + " line(s)");
  if (negotiation) p.notes.push_back("  contains telnet option negotiation");
  int shown = 0;
  bool authLogin = false;
  for (auto& l : lines) {
    if (shown++ < 12) p.notes.push_back("  " + l);
    std::string u = upper(l);
    const std::string n_ = name;
    if (n_ == "FTP" || n_ == "POP3") {
      if (u.rfind("USER ", 0) == 0) p.credentials.push_back({n_ + " user", l.substr(5)});
      if (u.rfind("PASS ", 0) == 0) p.credentials.push_back({n_ + " password", l.substr(5)});
    } else if (n_ == "SMTP") {
      if (u.rfind("AUTH PLAIN ", 0) == 0) {
        std::string dec;
        if (base64Decode(l.substr(11), dec)) {
          for (auto& c : dec) if (c == 0) c = ':';
          p.credentials.push_back({"SMTP AUTH PLAIN", dec});
        }
      } else if (u.rfind("AUTH LOGIN", 0) == 0) {
        authLogin = true;
        p.notes.push_back("  AUTH LOGIN: base64 username/password follow in later lines");
        std::string rest = l.size() > 11 ? l.substr(11) : "";
        std::string dec;
        if (!rest.empty() && base64Decode(rest, dec)) p.credentials.push_back({"SMTP AUTH LOGIN user", dec});
      }
    } else if (n_ == "IMAP") {
      // tag LOGIN user pass
      std::size_t a = l.find(' ');
      if (a != std::string::npos && upper(l.substr(a + 1, 6)) == "LOGIN ") {
        std::string rest = l.substr(a + 7);
        std::size_t b = rest.find(' ');
        if (b != std::string::npos) p.credentials.push_back({"IMAP LOGIN", rest.substr(0, b) + ":" + rest.substr(b + 1)});
      }
    }
  }
  (void)authLogin;
  if (!lines.empty()) {
    p.summary = lines[0].size() > 80 ? lines[0].substr(0, 80) : lines[0];
    if (lines.size() > 1) p.summary += "  (+" + num(lines.size() - 1) + " more)";
  } else {
    p.summary = negotiation ? "option negotiation" : "(no text)";
  }
  return true;
}

}  // namespace aperture
