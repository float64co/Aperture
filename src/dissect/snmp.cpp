// (C) Float64 2016 MIT license

// SNMP v1, v2c and v3. The v1/v2c community string is a password in the clear.

#include <string>

#include "dissect/ber.hpp"
#include "dissect/common.hpp"
#include "dissect/dissectors.hpp"

namespace aperture {
namespace dissect {

bool analyzeSnmp(const u8* d, std::size_t n, PacketInfo& p) {
  if (!onPort(p, 161) && !onPort(p, 162)) return false;
  Reader r(d, n), msg(d, 0), v(d, 0), item(d, 0);
  unsigned tag = 0;
  if (!berNext(r, tag, msg) || tag != 0x30 || !berNext(msg, tag, v) || tag != 0x02) return false;
  const unsigned long long version = berUint(v);
  if (version > 3) return false;
  const std::string ver = version == 0 ? "v1" : version == 1 ? "v2c" : version == 3 ? "v3" : "v2";
  p.proto = "SNMP";
  p.summary = ver;
  field(p, "snmp.version", ver);
  if (version == 3) {
    p.notes.push_back("SNMP v3: authenticated and possibly encrypted");
    return true;
  }
  if (!berNext(msg, tag, item) || tag != 0x04) return true;
  const std::string community = berString(item);
  field(p, "snmp.community", community);
  p.credentials.push_back({"SNMP community", community});
  p.notes.push_back("SNMP " + ver + " (cleartext!)  community: " + community);
  Reader pdu(d, 0);
  if (!berNext(msg, tag, pdu) || (tag & 0xe0) != 0xa0) return true;
  static const char* kinds[] = {"get-request", "get-next-request", "response", "set-request", "trap", "get-bulk-request", "inform", "trap-v2", "report"};
  const std::string kind = (tag & 0x1f) < 9 ? kinds[tag & 0x1f] : "pdu";
  field(p, "snmp.pdu", kind);
  p.summary = ver + " " + kind;
  if ((tag & 0x1f) == 4) return true;  // v1 traps have a different layout
  Reader skip(d, 0), list(d, 0);
  for (int i = 0; i < 3; ++i)
    if (!berNext(pdu, tag, skip)) return true;
  if (!berNext(pdu, tag, list)) return true;
  for (int i = 0; i < 16 && list.left(); ++i) {
    Reader bind(d, 0), oid(d, 0);
    if (!berNext(list, tag, bind) || !berNext(bind, tag, oid) || tag != 0x06 || !oid.left()) break;
    const unsigned first = oid.u8();
    std::string name = num(first / 40) + "." + num(first % 40);
    unsigned long long part = 0;
    for (int k = 0; k < 64 && oid.left(); ++k) {
      const unsigned b = oid.u8();
      part = (part << 7) | (b & 0x7f);
      if (!(b & 0x80)) { name += "." + num(part); part = 0; }
    }
    field(p, "snmp.oid", name);
    p.notes.push_back("  OID " + name);
    if (i == 0) p.summary += " " + name;
  }
  return true;
}

}  // namespace dissect
}  // namespace aperture
