// (C) Float64 2016 MIT license

// Redis (RESP). AUTH sends the password in the clear.

#include <string>
#include <vector>

#include "dissect/ber.hpp"
#include "dissect/common.hpp"
#include "dissect/dissectors.hpp"

namespace aperture {
namespace dissect {

bool analyzeRedis(const u8* d, std::size_t n, PacketInfo& p) {
  if (!onPort(p, 6379) || n < 3) return false;
  const std::string s(reinterpret_cast<const char*>(d), n < 4096 ? n : 4096);
  const bool toServer = p.dport == 6379;
  const std::size_t eol = s.find("\r\n");
  if (eol == std::string::npos) return false;
  if (!toServer) {
    if (!std::strchr("+-:$*", s[0])) return false;
    p.proto = "Redis";
    p.summary = s.substr(0, eol);
    p.notes.push_back("Redis reply: " + p.summary);
    if (s[0] == '-') field(p, "redis.error", s.substr(1, eol - 1));
    return true;
  }
  std::vector<std::string> words;
  if (s[0] == '*') {  // array of bulk strings
    std::size_t pos = eol + 2;
    while (words.size() < 8 && pos < s.size() && s[pos] == '$') {
      const std::size_t e = s.find("\r\n", pos);
      if (e == std::string::npos) break;
      std::size_t len = 0;
      for (std::size_t i = pos + 1; i < e && s[i] >= '0' && s[i] <= '9' && len <= s.size(); ++i) len = len * 10 + static_cast<std::size_t>(s[i] - '0');
      if (e + 2 > s.size()) break;
      words.push_back(s.substr(e + 2, len < 200 ? len : 200));
      if (len > s.size()) break;
      pos = e + 2 + len + 2;
    }
  } else {  // inline command
    std::size_t pos = 0;
    while (words.size() < 8 && pos < eol) {
      std::size_t sp = s.find(' ', pos);
      if (sp == std::string::npos || sp > eol) sp = eol;
      words.push_back(s.substr(pos, sp - pos));
      pos = sp + 1;
    }
  }
  if (words.empty() || words[0].empty() || !std::isalpha(static_cast<unsigned char>(words[0][0]))) return false;
  const std::string cmd = upper(words[0]);
  p.proto = "Redis";
  p.summary = cmd;
  field(p, "redis.command", cmd);
  if (cmd == "AUTH" && words.size() > 1) {
    p.credentials.push_back({"Redis AUTH", words.size() > 2 ? words[1] + ":" + words[2] : words[1]});
  } else if (words.size() > 1) {
    field(p, "redis.key", words[1]);
    p.summary += " " + words[1];
  }
  p.notes.push_back("Redis command (cleartext!): " + p.summary);
  return true;
}

}  // namespace dissect
}  // namespace aperture
