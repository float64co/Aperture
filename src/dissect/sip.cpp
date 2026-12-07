// (C) Float64 2016 MIT license

// SIP, the signalling protocol of VoIP calls.

#include <string>

#include "dissect/ber.hpp"
#include "dissect/common.hpp"
#include "dissect/dissectors.hpp"

namespace aperture {
namespace dissect {

bool analyzeSip(const u8* d, std::size_t n, PacketInfo& p) {
  const std::string s(reinterpret_cast<const char*>(d), n < 8192 ? n : 8192);
  const std::string first = s.substr(0, s.find("\r\n"));
  const bool response = first.rfind("SIP/2.0 ", 0) == 0;
  const bool request = first.size() > 8 && first.compare(first.size() - 8, 8, " SIP/2.0") == 0;
  if (!response && !request) return false;
  p.proto = "SIP";
  p.summary = first;
  p.notes.push_back(std::string("SIP ") + (response ? "response" : "request") + " (cleartext!)");
  p.notes.push_back("  " + first);
  if (response) field(p, "sip.status", first.substr(8, 3));
  else field(p, "sip.method", first.substr(0, first.find(' ')));
  std::size_t pos = first.size() + 2;
  for (int i = 0; i < 40 && pos < s.size(); ++i) {
    std::size_t e = s.find("\r\n", pos);
    if (e == std::string::npos) e = s.size();
    if (e == pos) break;  // end of headers
    const std::string line = s.substr(pos, e - pos);
    pos = e + 2;
    const std::size_t colon = line.find(':');
    if (colon == std::string::npos) continue;
    const std::string key = lower(line.substr(0, colon));
    std::size_t v = colon + 1;
    while (v < line.size() && line[v] == ' ') ++v;
    const std::string value = line.substr(v);
    const char* name = key == "from" || key == "f" ? "sip.from" : key == "to" || key == "t" ? "sip.to"
                       : key == "call-id" || key == "i" ? "sip.callid" : key == "user-agent" ? "sip.useragent" : nullptr;
    if (name) {
      field(p, name, value);
      p.notes.push_back("  " + line);
    } else if (key == "authorization" || key == "proxy-authorization") {
      const std::size_t u = value.find("username=\"");
      if (u != std::string::npos) {
        const std::string user = value.substr(u + 10, value.find('"', u + 10) - u - 10);
        p.credentials.push_back({"SIP digest login", user + " (password hashed)"});
      }
      p.notes.push_back("  " + key + " present");
    }
  }
  return true;
}

}  // namespace dissect
}  // namespace aperture
