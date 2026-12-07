// (C) Float64 2016 MIT license

// PostgreSQL: logins, queries and errors.

#include <string>

#include "dissect/ber.hpp"
#include "dissect/common.hpp"
#include "dissect/dissectors.hpp"

namespace aperture {
namespace dissect {

bool analyzePgsql(const u8* d, std::size_t n, PacketInfo& p) {
  if (!onPort(p, 5432)) return false;
  const bool toServer = p.dport == 5432;
  Reader r(d, n);
  if (toServer && n >= 8 && d[0] == 0) {  // untyped: startup or TLS request
    r.skip(4);
    const std::uint32_t code = r.u32();
    if (code == 80877103) {
      p.proto = "PGSQL";
      p.summary = "SSL request";
      p.notes.push_back("PostgreSQL asks to switch to TLS");
      return true;
    }
    if ((code >> 16) != 3) return false;
    p.proto = "PGSQL";
    p.summary = "startup";
    p.notes.push_back("PostgreSQL startup (cleartext!)");
    for (int i = 0; i < 16 && r.peek() > 0; ++i) {
      const std::string key = r.cstr(), value = r.cstr();
      if (!r.ok()) break;
      p.notes.push_back("  " + key + ": " + value);
      if (key == "user") { field(p, "pgsql.user", value); p.summary += " user " + value; }
      if (key == "database") { field(p, "pgsql.database", value); p.summary += " db " + value; }
    }
    return true;
  }
  bool any = false;
  for (int i = 0; i < 16 && r.left() >= 5; ++i) {
    const char type = static_cast<char>(r.u8());
    const std::uint32_t len = r.u32();
    const char* known = toServer ? "QPBEDSXpFCH" : "RSKZTDCEINn123sGHWdc";
    if (len < 4 || len > (1u << 24) || !type || !std::strchr(known, type)) break;
    Reader body = r.sub(len - 4);
    std::string label;
    if (toServer && (type == 'Q' || type == 'P')) {
      if (type == 'P') body.cstr();  // statement name
      const std::string q = body.str(body.left() < 300 ? body.left() : 300);
      const std::string query = q.substr(0, q.find('\0'));
      field(p, "pgsql.query", query);
      label = "query: " + query;
    } else if (toServer && type == 'p') {
      const std::string secret = body.cstr();
      if (body.ok()) p.credentials.push_back({"PostgreSQL password", secret.substr(0, 100)});
      label = "password";
    } else if (!toServer && type == 'E') {
      for (int k = 0; k < 16 && body.peek() > 0; ++k) {
        const char what = static_cast<char>(body.u8());
        const std::string value = body.cstr();
        if (what == 'M') { field(p, "pgsql.error", value); label = "error: " + value; }
      }
    } else if (!toServer && type == 'R') {
      const std::uint32_t method = body.u32();
      label = method == 0 ? "authentication ok" : method == 3 ? "asks for a cleartext password" : method == 5 ? "asks for an MD5 password" : "authentication exchange";
    } else {
      label = std::string("message ") + type;
    }
    if (!any) { p.proto = "PGSQL"; p.summary = label; p.notes.push_back("PostgreSQL"); any = true; }
    if (!label.empty()) p.notes.push_back("  " + label);
  }
  return any;
}

}  // namespace dissect
}  // namespace aperture
