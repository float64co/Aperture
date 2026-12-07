// (C) Float64 2016 MIT license

// The old line-based protocols: FTP, POP3, SMTP, IMAP and Telnet.

#include <algorithm>
#include <cctype>
#include <cstring>
#include <string>
#include <vector>

#include "dissect/common.hpp"
#include "dissect/dissectors.hpp"

namespace aperture {
namespace dissect {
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
    field(p, wk == 21 ? "ftp.line" : wk == 110 ? "pop3.line" : wk == 143 ? "imap.line" : wk == 23 ? "telnet.line" : "smtp.line", l);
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

}  // namespace dissect
}  // namespace aperture
