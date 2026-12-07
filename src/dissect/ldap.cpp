// (C) Float64 2016 MIT license

// LDAP. A simple bind carries the password in the clear.

#include <string>

#include "dissect/ber.hpp"
#include "dissect/common.hpp"
#include "dissect/dissectors.hpp"

namespace aperture {
namespace dissect {

bool analyzeLdap(const u8* d, std::size_t n, PacketInfo& p) {
  if (!onPort(p, 389) && !onPort(p, 3268)) return false;
  Reader r(d, n), msg(d, 0), id(d, 0), op(d, 0);
  unsigned tag = 0, opTag = 0;
  if (!berNext(r, tag, msg) || tag != 0x30 || !berNext(msg, tag, id) || tag != 0x02 || !berNext(msg, opTag, op) || (opTag & 0xc0) != 0x40) return false;
  static const char* ops[] = {"bindRequest", "bindResponse", "unbindRequest", "searchRequest", "searchResultEntry", "searchResultDone",
                              "modifyRequest", "modifyResponse", "addRequest", "addResponse", "delRequest", "delResponse",
                              "modDNRequest", "modDNResponse", "compareRequest", "compareResponse", "abandonRequest", "", "",
                              "searchResultReference", "", "", "", "extendedRequest", "extendedResponse"};
  const unsigned kind = opTag & 0x1f;
  const std::string name = kind < 25 && *ops[kind] ? ops[kind] : "operation " + num(kind);
  p.proto = "LDAP";
  p.summary = name;
  field(p, "ldap.op", name);
  p.notes.push_back("LDAP " + name + "  message " + num(berUint(id)));
  Reader item(d, 0);
  if (kind == 0) {  // bind: version, name, authentication
    Reader version(d, 0), auth(d, 0);
    if (berNext(op, tag, version) && berNext(op, tag, item) && tag == 0x04) {
      const std::string dn = berString(item);
      field(p, "ldap.dn", dn);
      p.notes.push_back("  name: " + dn);
      p.summary += " " + dn;
      if (berNext(op, tag, auth) && tag == 0x80 && auth.left()) p.credentials.push_back({"LDAP simple bind", dn + ":" + berString(auth)});
    }
  } else if (kind == 3 || kind == 4) {  // search request or entry: the DN comes first
    if (berNext(op, tag, item) && tag == 0x04) {
      const std::string dn = berString(item);
      field(p, "ldap.dn", dn);
      p.notes.push_back((kind == 3 ? "  base: " : "  entry: ") + dn);
      p.summary += " " + dn;
    }
  } else if (kind == 1 || kind == 5 || kind == 7 || kind == 9 || kind == 11 || kind == 13 || kind == 15 || kind == 24) {
    if (berNext(op, tag, item) && tag == 0x0a) {
      const unsigned long long code = berUint(item);
      field(p, "ldap.result", code);
      p.summary += " result " + num(code);
      p.notes.push_back("  result code " + num(code) + (code == 0 ? " (success)" : code == 49 ? " (invalid credentials)" : ""));
    }
  }
  return true;
}

}  // namespace dissect
}  // namespace aperture
