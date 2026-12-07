// (C) Float64 2016 MIT license

// MySQL and MariaDB: server version, login name, queries and errors.

#include <string>

#include "dissect/ber.hpp"
#include "dissect/common.hpp"
#include "dissect/dissectors.hpp"

namespace aperture {
namespace dissect {

bool analyzeMysql(const u8* d, std::size_t n, PacketInfo& p) {
  if (!onPort(p, 3306)) return false;
  const bool toServer = p.dport == 3306;
  Reader r(d, n);
  const std::uint32_t len = r.u24le();
  const unsigned seq = r.u8();
  if (!r.ok() || len == 0 || len > (1u << 24) - 1) return false;
  Reader body = r.sub(len);
  std::string label;
  const int first = body.peek();
  if (!toServer && seq == 0 && first == 10) {
    body.skip(1);
    const std::string version = body.cstr();
    field(p, "mysql.version", version);
    label = "server greeting, version " + version;
  } else if (toServer && seq >= 1 && len >= 32) {
    const std::uint32_t caps = body.u32le();
    if (!(caps & 0x200)) return false;  // only the 4.1 protocol
    body.skip(4 + 1 + 23);
    if (caps & 0x800 && !body.left()) label = "switches to TLS";
    else {
      const std::string user = body.cstr();
      if (!body.ok()) return false;
      field(p, "mysql.user", user);
      label = "login user " + user;
    }
  } else if (toServer && seq == 0 && first == 3) {
    body.skip(1);
    const std::string query = body.str(body.left() < 300 ? body.left() : 300);
    field(p, "mysql.query", query);
    label = "query: " + query;
  } else if (!toServer && first == 0xff) {
    body.skip(1);
    const unsigned code = body.u16le();
    if (body.peek() == '#') body.skip(6);
    const std::string message = body.str(body.left() < 200 ? body.left() : 200);
    field(p, "mysql.error", message);
    label = "error " + num(code) + ": " + message;
  } else {
    label = toServer ? "client packet" : "server packet";
  }
  p.proto = "MySQL";
  p.summary = label;
  p.notes.push_back("MySQL " + label);
  return true;
}

}  // namespace dissect
}  // namespace aperture
