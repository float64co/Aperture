// (C) Float64 2016 MIT license

// Cleartext HTTP/1.x and SSDP.

#include <algorithm>
#include <cctype>
#include <cstring>
#include <string>
#include <utility>

#include "dissect/common.hpp"
#include "dissect/dissectors.hpp"

namespace aperture {
namespace dissect {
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
      const bool sip = std::strcmp(name, "HTTP") != 0;
      const std::size_t sp = line.find(' '), sp2 = sp == std::string::npos ? sp : line.find(' ', sp + 1);
      if (!sip && sp != std::string::npos) {
        if (resp) field(p, "http.status", line.substr(sp + 1, 3));
        else {
          field(p, "http.method", line.substr(0, sp));
          field(p, "http.uri", line.substr(sp + 1, sp2 == std::string::npos ? sp2 : sp2 - sp - 1));
        }
      }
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
      for (const auto& h : {std::make_pair("host: ", "http.host"), std::make_pair("user-agent: ", "http.useragent"),
                            std::make_pair("content-type: ", "http.content_type"), std::make_pair("server: ", "http.server"),
                            std::make_pair("referer: ", "http.referer")})
        if (low.rfind(h.first, 0) == 0) field(p, h.second, line.substr(std::strlen(h.first)));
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

}  // namespace dissect
}  // namespace aperture
